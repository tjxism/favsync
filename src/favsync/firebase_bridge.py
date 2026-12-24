"""Outbound Firestore Cloud Relay for managing favsync via Firebase Hosting."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import service_account

from favsync.config import SyncSettings, get_icloud_cookie_dir

FIRESTORE_SCOPES = ["https://www.googleapis.com/auth/datastore"]
FIRESTORE_BASE = "https://firestore.googleapis.com/v1"
CATALOG_PAGE_SIZE = 750
MAX_CATALOG_PAGES = 4


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_service_account_json(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Validate and parse a Google Cloud Service Account JSON credential."""
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in service account file: {exc}") from exc
    elif isinstance(raw, dict):
        data = dict(raw)
    else:
        raise ValueError("Service account payload must be JSON text or a dictionary.")

    if not isinstance(data, dict):
        raise ValueError("Service account JSON must be an object.")
    if data.get("type") != "service_account":
        raise ValueError("JSON must be a Google Cloud service_account key (type='service_account').")
    for required in ("project_id", "private_key", "client_email"):
        if not data.get(required):
            raise ValueError(f"Service account JSON is missing required field '{required}'.")
    return data


def to_firestore_value(val: Any) -> dict[str, Any]:
    """Encode a Python value into a Firestore REST API typed Value dict."""
    if val is None:
        return {"nullValue": None}
    if isinstance(val, bool):
        return {"booleanValue": val}
    if isinstance(val, int):
        return {"integerValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, str):
        return {"stringValue": val}
    if isinstance(val, (list, tuple)):
        return {"arrayValue": {"values": [to_firestore_value(v) for v in val]}}
    if isinstance(val, dict):
        return {
            "mapValue": {
                "fields": {str(k): to_firestore_value(v) for k, v in val.items()}
            }
        }
    return {"stringValue": str(val)}


def from_firestore_value(val: dict[str, Any]) -> Any:
    """Decode a Firestore REST API typed Value dict into a Python object."""
    if "nullValue" in val:
        return None
    if "booleanValue" in val:
        return bool(val["booleanValue"])
    if "integerValue" in val:
        return int(val["integerValue"])
    if "doubleValue" in val:
        return float(val["doubleValue"])
    if "stringValue" in val:
        return str(val["stringValue"])
    if "timestampValue" in val:
        return str(val["timestampValue"])
    if "arrayValue" in val:
        values = (val["arrayValue"] or {}).get("values") or []
        return [from_firestore_value(v) for v in values]
    if "mapValue" in val:
        fields = (val["mapValue"] or {}).get("fields") or {}
        return {k: from_firestore_value(v) for k, v in fields.items()}
    return None


def to_firestore_fields(data: dict[str, Any]) -> dict[str, Any]:
    """Convert a flat/nested Python dictionary to Firestore document fields."""
    return {str(k): to_firestore_value(v) for k, v in data.items()}


def from_firestore_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Convert a Firestore document fields dictionary into plain Python values."""
    return {k: from_firestore_value(v) for k, v in (fields or {}).items()}


class FirebaseBridge:
    """Background outbound Firestore relay for remote control without port forwarding."""

    def __init__(
        self,
        runtime: Any,
        *,
        session_factory: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.runtime = runtime
        self._session_factory = session_factory or self._default_session_factory
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._session: Any | None = None
        self._project_id: str | None = None
        self._client_email: str | None = None
        self._last_push_at: str | None = None
        self._last_error: str | None = None
        self._last_catalog_sig: tuple[int, int] | None = None
        self._last_processed_command_id: str | None = None
        self._fast_until: float = 0.0

    @staticmethod
    def _default_session_factory(sa_info: dict[str, Any]) -> AuthorizedSession:
        creds = service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=FIRESTORE_SCOPES,
        )
        return AuthorizedSession(creds)

    def _doc_url(self, project_id: str, doc_path: str) -> str:
        return f"{FIRESTORE_BASE}/projects/{project_id}/databases/(default)/documents/{doc_path}"

    def _get_config(self) -> tuple[bool, dict[str, Any] | None]:
        secrets = self.runtime.secret_store.load()
        sa_info = secrets.get("firebase_service_account")
        enabled = bool(secrets.get("firebase_enabled", False)) and isinstance(sa_info, dict)
        return enabled, sa_info if isinstance(sa_info, dict) else None

    def _ensure_session(self, sa_info: dict[str, Any]) -> tuple[Any, str]:
        with self._lock:
            project_id = str(sa_info["project_id"])
            client_email = str(sa_info["client_email"])
            if (
                self._session is None
                or self._project_id != project_id
                or self._client_email != client_email
            ):
                self._session = self._session_factory(sa_info)
                self._project_id = project_id
                self._client_email = client_email
            return self._session, project_id

    def start(self) -> None:
        """Start the background relay thread if not already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                daemon=True,
                name="favsync-firebase-bridge",
            )
            self._thread.start()

    def stop(self) -> None:
        """Stop the background relay thread cleanly."""
        self._stop_event.set()
        self._wakeup_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def notify(self, *, burst_seconds: float = 30.0) -> None:
        """Wake the relay thread immediately to push fresh status."""
        with self._lock:
            self._fast_until = max(self._fast_until, time.monotonic() + burst_seconds)
        self._wakeup_event.set()

    def reload(self) -> None:
        """Reset cached Firestore session after config changes and trigger an immediate push."""
        with self._lock:
            self._session = None
            self._project_id = None
            self._client_email = None
            self._last_catalog_sig = None
            self._last_error = None
        self.notify(burst_seconds=30.0)

    def bridge_status(self) -> dict[str, Any]:
        """Return safe status metadata for the local dashboard."""
        enabled, sa_info = self._get_config()
        with self._lock:
            return {
                "enabled": enabled,
                "configured": sa_info is not None,
                "project_id": sa_info.get("project_id") if sa_info else None,
                "client_email": sa_info.get("client_email") if sa_info else None,
                "last_push_at": self._last_push_at,
                "last_error": self._last_error,
            }

    def _write_doc(self, session: Any, project_id: str, doc_path: str, payload: dict[str, Any]) -> None:
        resp = session.patch(
            self._doc_url(project_id, doc_path),
            json={"fields": to_firestore_fields(payload)},
            timeout=20,
        )
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(
                f"Firestore write to '{doc_path}' failed (HTTP {resp.status_code}): {resp.text[:250]}"
            )

    def push_status(self, *, force_catalog: bool = False) -> bool:
        """Push current sanitized NAS status (and updated catalog pages) to Firestore."""
        enabled, sa_info = self._get_config()
        if not enabled or sa_info is None:
            return False

        session, project_id = self._ensure_session(sa_info)
        status = self.runtime.build_status()
        counts = status["counts"]
        catalog_sig = (int(counts.get("total_synced", 0)), int(counts.get("unfavorited", 0)))

        catalog_pages = 0
        if force_catalog or self._last_catalog_sig != catalog_sig:
            all_assets = self.runtime.db.query_assets(
                limit=CATALOG_PAGE_SIZE * MAX_CATALOG_PAGES,
                offset=0,
            )["items"]
            compact = [
                {
                    "icloud_id": a["icloud_id"],
                    "filename": a["filename"],
                    "item_type": a["item_type"],
                    "size_bytes": a["size_bytes"],
                    "is_favorite": bool(a["is_favorite"]),
                    "in_album": bool(a["in_album"]),
                    "album_names": str(a.get("album_names") or ""),
                    "first_synced_at": a["first_synced_at"],
                    "google_product_url": a["google_product_url"],
                }
                for a in all_assets
            ]
            for page_idx in range(MAX_CATALOG_PAGES):
                chunk = compact[
                    page_idx * CATALOG_PAGE_SIZE : (page_idx + 1) * CATALOG_PAGE_SIZE
                ]
                if chunk or page_idx == 0:
                    self._write_doc(
                        session,
                        project_id,
                        f"favsync/catalog_{page_idx}",
                        {"items": chunk, "updated_at": _utc_now_iso()},
                    )
                    if chunk:
                        catalog_pages = page_idx + 1
                else:
                    self._write_doc(
                        session,
                        project_id,
                        f"favsync/catalog_{page_idx}",
                        {"items": [], "updated_at": _utc_now_iso()},
                    )
            with self._lock:
                self._last_catalog_sig = catalog_sig
        else:
            total = int(counts.get("total_synced", 0))
            catalog_pages = min(
                MAX_CATALOG_PAGES,
                (total + CATALOG_PAGE_SIZE - 1) // CATALOG_PAGE_SIZE if total > 0 else 1,
            )

        errors = self.runtime.db.list_sync_errors(limit=30)["items"]
        sync_job = dict(status["sync_job"])
        sync_job["logs"] = list(sync_job.get("logs") or [])[-80:]

        doc_payload = {
            "icloud": status["icloud"],
            "google": status["google"],
            "settings": status["settings"],
            "icloud_albums": status.get("icloud_albums") or [],
            "icloud_albums_updated_at": status.get("icloud_albums_updated_at"),
            "counts": counts,
            "sync_job": sync_job,
            "recent_runs": (status.get("recent_runs") or [])[:15],
            "recent_errors": errors,
            "catalog_pages": catalog_pages,
            "updated_at": _utc_now_iso(),
        }
        self._write_doc(session, project_id, "favsync/status", doc_payload)
        with self._lock:
            self._last_push_at = doc_payload["updated_at"]
            self._last_error = None
        return True

    def _execute_command(self, action: str, payload: dict[str, Any]) -> str:
        if action == "sync_now":
            self.runtime.trigger_sync(dry_run=False)
            return "ok: sync started"
        if action == "dry_run":
            self.runtime.trigger_sync(dry_run=True)
            return "ok: dry run started"
        if action == "stop_sync":
            stopped = self.runtime.request_stop_sync()
            return "ok: stop requested" if stopped else "ok: no sync was running"
        if action == "toggle_schedule":
            current = self.runtime.db.load_sync_settings()
            new_enabled = (
                bool(payload["enabled"])
                if "enabled" in payload
                else not current.auto_sync_enabled
            )
            current.auto_sync_enabled = new_enabled
            self.runtime.db.save_sync_settings(current)
            return f"ok: schedule {'enabled' if new_enabled else 'paused'}"
        if action == "update_settings":
            current = self.runtime.db.load_sync_settings()
            merged = {**current.to_dict(), **payload}
            updated = SyncSettings.from_dict(merged)
            self.runtime.db.save_sync_settings(updated)
            return "ok: settings saved"
        if action == "clear_errors":
            removed = self.runtime.db.clear_sync_errors()
            return f"ok: cleared {removed} error(s)"
        if action == "refresh_albums":
            res = self.runtime.refresh_icloud_albums()
            return f"ok: updated {len(res['albums'])} iCloud album(s)"
        if action == "request_icloud_2fa":
            accept_terms_val = (
                payload.get("accept_terms") if "accept_terms" in payload else None
            )
            res = self.runtime.icloud_auth.request_2fa_renewal(
                self.runtime.secret_store,
                cookie_dir=get_icloud_cookie_dir(self.runtime.data_dir),
                accept_terms=(
                    bool(accept_terms_val) if accept_terms_val is not None else None
                ),
            )
            return f"ok: {res.get('message') or res.get('status')}"
        if action == "icloud_login":
            res = self.runtime.icloud_auth.start_login(
                self.runtime.secret_store,
                apple_id=str(payload.get("apple_id") or ""),
                password=str(payload.get("password") or ""),
                cookie_dir=get_icloud_cookie_dir(self.runtime.data_dir),
                china_mainland=bool(payload.get("china_mainland", False)),
                accept_terms=bool(payload.get("accept_terms", False)),
                save_password=bool(payload.get("save_password", True)),
            )
            if res.get("status") == "security_key_unsupported":
                return f"error: {res.get('message')}"
            return f"ok: {res.get('message') or res.get('status')}"
        if action == "verify_icloud_2fa":
            code = str(payload.get("code") or "")
            res = self.runtime.icloud_auth.verify_2fa(self.runtime.secret_store, code)
            if res.get("ok") is False:
                return f"error: {res.get('message') or 'Invalid verification code.'}"
            return f"ok: {res.get('message') or res.get('status')}"
        if action == "send_icloud_2sa":
            idx = int(payload.get("device_index") or 0)
            self.runtime.icloud_auth.send_2sa_code(idx)
            return "ok: Verification code sent to selected device."
        if action == "verify_icloud_2sa":
            idx = int(payload.get("device_index") or 0)
            code = str(payload.get("code") or "")
            res = self.runtime.icloud_auth.verify_2sa(
                self.runtime.secret_store,
                code,
                device_index=idx,
            )
            if res.get("ok") is False:
                return f"error: {res.get('message') or 'Invalid 2SA verification code.'}"
            return f"ok: {res.get('message') or res.get('status')}"
        if action == "icloud_logout":
            self.runtime.icloud_auth.logout(
                self.runtime.secret_store,
                cookie_dir=get_icloud_cookie_dir(self.runtime.data_dir),
            )
            return "ok: Disconnected iCloud on NAS."
        if action == "google_oauth_start":
            redirect_uri = payload.get("redirect_uri")
            res = self.runtime.start_google_oauth(
                redirect_uri=str(redirect_uri) if redirect_uri else None,
            )
            return "ok: Google authorization link ready — tap Open Google Authorization below."
        if action == "google_oauth_complete":
            code_or_url = str(payload.get("code_or_url") or "")
            self.runtime.complete_google_oauth(code_or_url)
            return "ok: Google Photos reconnected on NAS."
        if action == "google_logout":
            self.runtime.secret_store.delete(
                "google_token", "google_oauth_pending", "google_auth_error"
            )
            return "ok: Disconnected Google Photos on NAS."
        return f"error: unknown action '{action}'"

    def poll_commands(self) -> bool:
        """Check favsync/commands in Firestore and execute any pending command."""
        enabled, sa_info = self._get_config()
        if not enabled or sa_info is None:
            return False

        session, project_id = self._ensure_session(sa_info)
        resp = session.get(self._doc_url(project_id, "favsync/commands"), timeout=15)
        if resp.status_code == 404:
            return False
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(
                f"Firestore read of 'favsync/commands' failed (HTTP {resp.status_code}): {resp.text[:250]}"
            )

        body = resp.json()
        fields = from_firestore_fields(body.get("fields") or {})
        command_id = str(fields.get("command_id") or "").strip()
        processed_id = str(fields.get("processed_command_id") or "").strip()
        if not command_id or command_id == processed_id or command_id == self._last_processed_command_id:
            return False

        action = str(fields.get("action") or "").strip()
        payload = fields.get("payload") if isinstance(fields.get("payload"), dict) else {}
        if (
            "password" in payload
            or "code_or_url" in payload
            or action in ("icloud_login", "google_oauth_complete")
        ):
            self._write_doc(
                session,
                project_id,
                "favsync/commands",
                {
                    "command_id": command_id,
                    "action": action,
                    "payload": {},
                    "status": "processing",
                },
            )
        try:
            result_msg = self._execute_command(action, payload)
        except Exception as exc:
            result_msg = f"error: {exc}"

        self._last_processed_command_id = command_id
        ack_payload = {
            "command_id": command_id,
            "action": action,
            "payload": {},
            "processed_command_id": command_id,
            "processed_at": _utc_now_iso(),
            "result": result_msg,
        }
        self._write_doc(session, project_id, "favsync/commands", ack_payload)
        self.push_status()
        self.notify(burst_seconds=30.0)
        return True

    def _run_loop(self) -> None:
        last_push = 0.0
        last_poll = 0.0
        while not self._stop_event.is_set():
            enabled, _sa = self._get_config()
            if not enabled:
                self._wakeup_event.wait(timeout=5.0)
                self._wakeup_event.clear()
                continue

            now = time.monotonic()
            with self.runtime.job_lock:
                sync_running = self.runtime.job_running
            fast_mode = sync_running or (now < self._fast_until)
            push_interval = 4.0 if sync_running else (10.0 if fast_mode else 300.0)
            poll_interval = 3.0 if fast_mode else 15.0

            woke_early = self._wakeup_event.is_set()
            self._wakeup_event.clear()

            try:
                if now - last_poll >= poll_interval or woke_early:
                    self.poll_commands()
                    last_poll = time.monotonic()
                if now - last_push >= push_interval or woke_early:
                    self.push_status()
                    last_push = time.monotonic()
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)

            sleep_for = min(push_interval, poll_interval)
            self._wakeup_event.wait(timeout=sleep_for)
