"""Tests for Firestore Cloud Relay encoding, validation, status push, and command execution."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import favsync.icloud_client as icloud_client_mod
from favsync.config import get_icloud_cookie_dir
from favsync.firebase_bridge import (
    FirebaseBridge,
    from_firestore_fields,
    to_firestore_fields,
    validate_service_account_json,
)
from favsync.icloud_client import ICloudReauthRequiredError
from favsync.web import AppRuntime


def test_firestore_value_roundtrip() -> None:
    payload = {
        "flag": True,
        "count": 1177,
        "ratio": 0.75,
        "label": "iPhone Favorites",
        "missing": None,
        "tags": ["a", 2, False],
        "nested": {"running": False, "nested_int": 42},
    }
    encoded = to_firestore_fields(payload)
    assert encoded["flag"] == {"booleanValue": True}
    assert encoded["count"] == {"integerValue": "1177"}
    decoded = from_firestore_fields(encoded)
    assert decoded == payload


def test_validate_service_account_json() -> None:
    with pytest.raises(ValueError):
        validate_service_account_json("{}")
    with pytest.raises(ValueError, match="missing required field"):
        validate_service_account_json('{"type":"service_account","project_id":"p1"}')

    valid = validate_service_account_json(
        {
            "type": "service_account",
            "project_id": "favsync-517713",
            "private_key": "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----\n",
            "client_email": "relay@favsync-517713.iam.gserviceaccount.com",
        }
    )
    assert valid["project_id"] == "favsync-517713"


@dataclass
class FakeHTTPResp:
    status_code: int
    _json: dict[str, Any]
    text: str = ""

    def json(self) -> dict[str, Any]:
        return self._json


class FakeFirestoreSession:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    def get(self, url: str, timeout: int = 15) -> FakeHTTPResp:
        if url not in self.docs:
            return FakeHTTPResp(404, {})
        return FakeHTTPResp(200, {"fields": self.docs[url]})

    def patch(self, url: str, json: dict[str, Any], timeout: int = 20) -> FakeHTTPResp:
        self.docs[url] = json["fields"]
        return FakeHTTPResp(200, {"fields": self.docs[url]})


def test_firebase_bridge_push_and_commands(tmp_path: Path) -> None:
    runtime = AppRuntime(tmp_path / "fbdata")
    try:
        sa = {
            "type": "service_account",
            "project_id": "favsync-517713",
            "private_key": "dummy-key",
            "client_email": "relay@favsync-517713.iam.gserviceaccount.com",
        }
        runtime.secret_store.update(firebase_service_account=sa, firebase_enabled=True)
        runtime.db.upsert_asset(
            icloud_id="img-1",
            filename="IMG_0001.HEIC",
            item_type="image",
            asset_date="2026-12-10T10:00:00+00:00",
            size_bytes=1234,
            sha256="sha1",
            google_media_item_id="gp-1",
            google_product_url="https://photos.google.com/lr/photo/gp-1",
            album_id="alb-1",
            in_album=True,
            is_favorite=True,
        )

        fake_session = FakeFirestoreSession()
        bridge = FirebaseBridge(runtime, session_factory=lambda _sa: fake_session)

        assert bridge.push_status() is True
        status_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-517713/"
            "databases/(default)/documents/favsync/status"
        )
        catalog_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-517713/"
            "databases/(default)/documents/favsync/catalog_0"
        )
        assert status_url in fake_session.docs
        assert catalog_url in fake_session.docs

        status_decoded = from_firestore_fields(fake_session.docs[status_url])
        assert status_decoded["counts"]["total_synced"] == 1
        catalog_decoded = from_firestore_fields(fake_session.docs[catalog_url])
        assert catalog_decoded["items"][0]["filename"] == "IMG_0001.HEIC"

        # Simulate a remote toggle_schedule command in Firestore
        cmd_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-517713/"
            "databases/(default)/documents/favsync/commands"
        )
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-1",
                "action": "toggle_schedule",
                "payload": {"enabled": True},
            }
        )
        assert bridge.poll_commands() is True
        assert runtime.db.load_sync_settings().auto_sync_enabled is True
        ack_decoded = from_firestore_fields(fake_session.docs[cmd_url])
        assert ack_decoded["processed_command_id"] == "cmd-1"
        assert ack_decoded["result"] == "ok: schedule enabled"
        # Re-polling the same command should be a no-op
        assert bridge.poll_commands() is False

        # Simulate stop_sync command when idle
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-2",
                "action": "stop_sync",
                "payload": {},
            }
        )
        assert bridge.poll_commands() is True
        ack2 = from_firestore_fields(fake_session.docs[cmd_url])
        assert ack2["processed_command_id"] == "cmd-2"
    finally:
        runtime.db.close()


def test_firebase_bridge_remote_icloud_login_2fa_and_password_scrub(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    runtime = AppRuntime(tmp_path / "fbicloud")

    class FakeSession:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class FakePyiCloud:
        next_requires_2fa = True
        request_calls = 0

        def __init__(self, apple_id: str, password: str, **_kwargs: Any) -> None:
            self.apple_id = apple_id
            self.password = password
            self.session = FakeSession()
            self.requires_2fa = FakePyiCloud.next_requires_2fa
            self.requires_2sa = False
            self.security_key_names: list[str] = []
            self.is_trusted_session = False

        def request_2fa_code(self) -> bool:
            FakePyiCloud.request_calls += 1
            return True

        def validate_2fa_code(self, code: str) -> bool:
            return code == "654321"

        def trust_session(self) -> bool:
            self.is_trusted_session = True
            return True

    monkeypatch.setattr(icloud_client_mod, "PyiCloudService", FakePyiCloud)

    try:
        sa = {
            "type": "service_account",
            "project_id": "favsync-e738c",
            "private_key": "dummy-key",
            "client_email": "relay@favsync-e738c.iam.gserviceaccount.com",
        }
        runtime.secret_store.update(firebase_service_account=sa, firebase_enabled=True)
        fake_session = FakeFirestoreSession()
        bridge = FirebaseBridge(runtime, session_factory=lambda _sa: fake_session)

        cmd_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/commands"
        )
        status_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/status"
        )

        # Track intermediate writes so we verify password payload is scrubbed immediately
        written_docs: list[dict[str, Any]] = []
        orig_patch = fake_session.patch

        def spy_patch(url: str, json: dict[str, Any], timeout: int = 20) -> FakeHTTPResp:
            if url == cmd_url:
                written_docs.append(from_firestore_fields(json["fields"]))
            return orig_patch(url, json=json, timeout=timeout)

        fake_session.patch = spy_patch  # type: ignore[method-assign]

        # 1. Remote Apple ID + password login triggers 2FA and scrubs password immediately
        secret_pw = "SuperSecretApplePassword!"
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-login",
                "action": "icloud_login",
                "payload": {
                    "apple_id": "user@icloud.com",
                    "password": secret_pw,
                    "save_password": True,
                },
            }
        )
        assert bridge.poll_commands() is True
        assert FakePyiCloud.request_calls == 1
        assert len(written_docs) >= 2
        assert written_docs[0]["status"] == "processing"
        assert written_docs[0]["payload"] == {}
        assert secret_pw not in str(fake_session.docs)

        st1 = from_firestore_fields(fake_session.docs[status_url])
        assert st1["icloud"]["connected"] is False
        assert st1["icloud"]["reauth_required"] is True
        assert st1["icloud"]["pending_state"] == "2fa_required"

        # 2. Wrong 2FA code returns error and preserves 2fa_required challenge
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-2fa-bad",
                "action": "verify_icloud_2fa",
                "payload": {"code": "000000"},
            }
        )
        assert bridge.poll_commands() is True
        ack_bad = from_firestore_fields(fake_session.docs[cmd_url])
        assert ack_bad["result"].startswith("error:")
        st_bad = from_firestore_fields(fake_session.docs[status_url])
        assert st_bad["icloud"]["connected"] is False
        assert st_bad["icloud"]["pending_state"] == "2fa_required"

        # 3. Valid 2FA code completes auth and clears reauth_required/pending_state
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-2fa-good",
                "action": "verify_icloud_2fa",
                "payload": {"code": "654321"},
            }
        )
        assert bridge.poll_commands() is True
        ack_good = from_firestore_fields(fake_session.docs[cmd_url])
        assert ack_good["result"].startswith("ok:")
        st2 = from_firestore_fields(fake_session.docs[status_url])
        assert st2["icloud"]["connected"] is True
        assert st2["icloud"]["reauth_required"] is False
        assert st2["icloud"]["pending_state"] is None

        # 4. Expired session detected during background open_authenticated_service
        FakePyiCloud.next_requires_2fa = True
        with pytest.raises(ICloudReauthRequiredError):
            runtime.icloud_auth.open_authenticated_service(
                runtime.secret_store,
                cookie_dir=get_icloud_cookie_dir(runtime.data_dir),
            )
        bridge.push_status()
        st3 = from_firestore_fields(fake_session.docs[status_url])
        assert st3["icloud"]["connected"] is False
        assert st3["icloud"]["has_saved_credentials"] is True
        assert st3["icloud"]["reauth_required"] is True
        assert st3["icloud"]["pending_state"] == "2fa_required"

        # Remote request_icloud_2fa refreshes challenge using NAS-saved password
        before_calls = FakePyiCloud.request_calls
        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-renew",
                "action": "request_icloud_2fa",
                "payload": {},
            }
        )
        assert bridge.poll_commands() is True
        assert FakePyiCloud.request_calls == before_calls + 1
        st4 = from_firestore_fields(fake_session.docs[status_url])
        assert st4["icloud"]["pending_state"] == "2fa_required"
    finally:
        runtime.db.close()


def test_firebase_bridge_refresh_albums_and_select_albums(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = AppRuntime(tmp_path / "fb_albums")
    fake_session = FakeFirestoreSession()
    sa_payload = {
        "type": "service_account",
        "project_id": "favsync-e738c",
        "private_key": "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n",
        "client_email": "fb@favsync-e738c.iam.gserviceaccount.com",
    }
    runtime.secret_store.update(firebase_service_account=sa_payload, firebase_enabled=True)

    sample_albums = [
        {"id": "alb-milo", "name": "Milo", "fullname": "Milo", "scope": "private"},
        {"id": "alb-leica", "name": "Leica", "fullname": "Leica", "scope": "private"},
    ]

    def fake_refresh() -> dict[str, Any]:
        ts = runtime.db.save_icloud_albums(sample_albums)
        return {"ok": True, "albums": sample_albums, "updated_at": ts}

    monkeypatch.setattr(runtime, "refresh_icloud_albums", fake_refresh)
    bridge = FirebaseBridge(runtime, session_factory=lambda _sa: fake_session)

    try:
        cmd_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/commands"
        )
        status_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/status"
        )

        fake_session.docs[cmd_url] = to_firestore_fields(
            {"command_id": "cmd-refresh-albums", "action": "refresh_albums", "payload": {}}
        )
        assert bridge.poll_commands() is True
        st1 = from_firestore_fields(fake_session.docs[status_url])
        assert [a["id"] for a in st1["icloud_albums"]] == ["alb-milo", "alb-leica"]
        assert st1["icloud_albums_updated_at"] is not None

        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-save-albums",
                "action": "update_settings",
                "payload": {"selected_icloud_albums": ["alb-milo"]},
            }
        )
        assert bridge.poll_commands() is True
        st2 = from_firestore_fields(fake_session.docs[status_url])
        assert st2["settings"]["selected_icloud_albums"] == ["alb-milo"]
    finally:
        runtime.db.close()


def test_firebase_bridge_remote_google_oauth_and_code_scrub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = AppRuntime(tmp_path / "fb_google")
    fake_session = FakeFirestoreSession()
    sa_payload = {
        "type": "service_account",
        "project_id": "favsync-e738c",
        "private_key": "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n",
        "client_email": "fb@favsync-e738c.iam.gserviceaccount.com",
    }
    client_config = {
        "installed": {
            "client_id": "cid.apps.googleusercontent.com",
            "client_secret": "csecret",
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    }
    runtime.secret_store.update(
        firebase_service_account=sa_payload,
        firebase_enabled=True,
        google_client_config=client_config,
        google_auth_error="Google Photos authorization has expired or been revoked.",
    )

    def fake_start_oauth(_cfg: Any, *, redirect_uri: str, secret_store: Any) -> tuple[str, str]:
        url = f"https://accounts.google.com/o/oauth2/auth?state=st-1&redirect_uri={redirect_uri}"
        secret_store.update(
            google_oauth_pending={
                "state": "st-1",
                "redirect_uri": redirect_uri,
                "auth_url": url,
            }
        )
        return url, "st-1"

    def fake_finish_oauth(_cfg: Any, code_or_url: str, *, expected_state: str | None = None, secret_store: Any) -> Any:
        assert "secret-auth-code" in code_or_url
        secret_store.update(google_token='{"token":"tok","refresh_token":"rtok"}')
        secret_store.delete("google_oauth_pending")
        return None

    monkeypatch.setattr(runtime.google_oauth, "start_oauth", fake_start_oauth)
    monkeypatch.setattr(runtime.google_oauth, "finish_oauth", fake_finish_oauth)
    monkeypatch.setattr("favsync.web.load_google_credentials", lambda ss: object() if ss.load().get("google_token") else None)

    bridge = FirebaseBridge(runtime, session_factory=lambda _sa: fake_session)
    try:
        cmd_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/commands"
        )
        status_url = (
            "https://firestore.googleapis.com/v1/projects/favsync-e738c/"
            "databases/(default)/documents/favsync/status"
        )

        # Status reflects expired Google auth
        assert bridge.push_status() is True
        st0 = from_firestore_fields(fake_session.docs[status_url])
        assert st0["google"]["connected"] is False
        assert st0["google"]["reauth_required"] is True

        # Start remote Google OAuth -> exposes auth_url in status
        fake_session.docs[cmd_url] = to_firestore_fields(
            {"command_id": "cmd-gp-start", "action": "google_oauth_start", "payload": {}}
        )
        assert bridge.poll_commands() is True
        st1 = from_firestore_fields(fake_session.docs[status_url])
        assert st1["google"]["oauth_pending"] is True
        assert st1["google"]["auth_url"].startswith("https://accounts.google.com/o/oauth2/auth")

        # Complete remote Google OAuth -> scrubs code_or_url immediately & clears reauth_required
        written_cmds: list[dict[str, Any]] = []
        orig_patch = fake_session.patch

        def spy_patch(url: str, json: dict[str, Any], timeout: int = 20) -> FakeHTTPResp:
            if url == cmd_url:
                written_cmds.append(from_firestore_fields(json["fields"]))
            return orig_patch(url, json=json, timeout=timeout)

        fake_session.patch = spy_patch  # type: ignore[method-assign]

        fake_session.docs[cmd_url] = to_firestore_fields(
            {
                "command_id": "cmd-gp-complete",
                "action": "google_oauth_complete",
                "payload": {"code_or_url": "http://localhost:8765/api/google/oauth/callback?code=secret-auth-code"},
            }
        )
        assert bridge.poll_commands() is True
        assert written_cmds[0]["status"] == "processing"
        assert written_cmds[0]["payload"] == {}
        assert "secret-auth-code" not in str(fake_session.docs)

        st2 = from_firestore_fields(fake_session.docs[status_url])
        assert st2["google"]["connected"] is True
        assert st2["google"]["reauth_required"] is False
        assert st2["google"]["auth_error"] is None
    finally:
        runtime.db.close()
