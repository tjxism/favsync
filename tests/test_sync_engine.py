"""Integration tests for SyncEngine and FastAPI endpoints using fake iCloud/Google clients."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from pyicloud.exceptions import PyiCloudServiceNotActivatedException

import favsync.icloud_client as icloud_client_mod
from favsync.config import SecretStore, ensure_data_dirs
from favsync.db import StateDB
from favsync.gphotos_client import GooglePhotosAPIError
from favsync.sync_engine import SyncEngine
from favsync.web import create_app


@dataclass
class FakePhotoAsset:
    id: str
    filename: str
    data: bytes
    item_type: str = "image"
    is_live_photo: bool = False
    asset_date: datetime = field(
        default_factory=lambda: datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    )
    download_calls: int = 0

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def versions(self) -> dict[str, dict[str, Any]]:
        return {
            "original": {
                "filename": self.filename,
                "size": len(self.data),
            }
        }

    def download(self, version: str = "original") -> bytes:
        self.download_calls += 1
        return self.data


class FakePhotosContainer:
    def __init__(self, all_photos: list[FakePhotoAsset], favorites: list[FakePhotoAsset]) -> None:
        self.all = all_photos
        self.albums = {"Favorites": favorites, "All Photos": all_photos}
        self.libraries: dict[str, Any] = {}


class FakeICloudService:
    def __init__(self, all_photos: list[FakePhotoAsset], favorites: list[FakePhotoAsset]) -> None:
        self.photos = FakePhotosContainer(all_photos, favorites)


class FakeGooglePhotosClient:
    def __init__(self) -> None:
        self.albums: dict[str, str] = {}
        self.album_items: dict[str, list[str]] = {}
        self.uploaded_items: list[tuple[str, bytes, str | None]] = []
        self.add_calls: list[tuple[str, list[str]]] = []
        self.remove_calls: list[tuple[str, list[str]]] = []
        self._counter = 0

    def ensure_album(self, title: str, cached_album_id: str | None = None) -> str:
        if cached_album_id and cached_album_id in self.album_items:
            return cached_album_id
        for alb_id, alb_title in self.albums.items():
            if alb_title == title:
                return alb_id
        self._counter += 1
        alb_id = f"alb-{self._counter}"
        self.albums[alb_id] = title
        self.album_items[alb_id] = []
        return alb_id

    def upload_bytes(self, data: bytes, filename: str) -> str:
        self._counter += 1
        token = f"tok-{self._counter}"
        self._pending_uploads = getattr(self, "_pending_uploads", {})
        self._pending_uploads[token] = (filename, data)
        return token

    def create_media_item(
        self,
        upload_token: str,
        filename: str,
        *,
        album_id: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        orig_name, data = self._pending_uploads.pop(upload_token)
        assert orig_name == filename
        self._counter += 1
        media_id = f"gp-{self._counter}"
        self.uploaded_items.append((filename, data, album_id))
        if album_id:
            self.album_items.setdefault(album_id, []).append(media_id)
        return {
            "id": media_id,
            "productUrl": f"https://photos.google.com/lr/photo/{media_id}",
            "filename": filename,
        }

    def add_to_album(self, album_id: str, media_item_ids: list[str]) -> None:
        self.add_calls.append((album_id, list(media_item_ids)))
        items = self.album_items.setdefault(album_id, [])
        for mid in media_item_ids:
            if mid not in items:
                items.append(mid)

    def remove_from_album(self, album_id: str, media_item_ids: list[str]) -> None:
        self.remove_calls.append((album_id, list(media_item_ids)))
        items = self.album_items.setdefault(album_id, [])
        self.album_items[album_id] = [m for m in items if m not in media_item_ids]


def test_sync_engine_full_lifecycle(tmp_path: Path) -> None:
    data_dir = ensure_data_dirs(tmp_path / "data")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    engine = SyncEngine(db, secret_store, data_dir)

    fav1 = FakePhotoAsset("id-1", "IMG_0001.HEIC", b"fav-1-bytes")
    fav2 = FakePhotoAsset("id-2", "IMG_0002.MOV", b"fav-2-bytes", item_type="movie")
    non_fav = FakePhotoAsset("id-3", "IMG_9999.JPG", b"ignored-non-favorite")

    fake_icloud = FakeICloudService([fav1, fav2, non_fav], [fav1, fav2])
    fake_gphotos = FakeGooglePhotosClient()

    try:
        # 1. Dry-run makes zero mutating Google Photos calls
        dry = engine.run_sync(dry_run=True, icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert dry["status"] == "dry_run"
        assert dry["favorites_found"] == 2
        assert dry["uploaded_count"] == 2
        assert fake_gphotos.uploaded_items == []
        assert fake_gphotos.albums == {}
        assert fav1.download_calls == 0

        # 2. Initial real sync uploads ONLY the 2 Favorites and puts them in "iPhone Favorites"
        run1 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run1["status"] == "succeeded"
        assert run1["favorites_found"] == 2
        assert run1["uploaded_count"] == 2
        assert run1["skipped_count"] == 0
        assert non_fav.download_calls == 0
        assert [item[0] for item in fake_gphotos.uploaded_items] == ["IMG_0001.HEIC", "IMG_0002.MOV"]
        alb_id = db.get_setting("album_id:iPhone Favorites")
        assert alb_id is not None
        assert len(fake_gphotos.album_items[alb_id]) == 2

        # 3. Second sync skips already-synced Favorites without downloading
        run2 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run2["uploaded_count"] == 0
        assert run2["skipped_count"] == 2
        assert fav1.download_calls == 1
        assert fav2.download_calls == 1

        # 4. Partial scan (limit=1) with only fav1 visited must NOT unfavorite fav2
        partial = engine.run_sync(limit=1, icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert partial["favorites_found"] == 1
        assert partial["removed_from_album_count"] == 0
        assert db.get_asset("id-2")["is_favorite"] == 1
        assert db.get_asset("id-2")["in_album"] == 1

        # 5. Unfavoriting fav2 removes it from "iPhone Favorites" album
        fake_icloud.photos.albums["Favorites"] = [fav1]
        run3 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run3["favorites_found"] == 1
        assert run3["removed_from_album_count"] == 1
        assert db.get_asset("id-2")["is_favorite"] == 0
        assert db.get_asset("id-2")["in_album"] == 0
        assert len(fake_gphotos.remove_calls) == 1
        assert len(fake_gphotos.album_items[alb_id]) == 1

        # 6. Re-favoriting fav2 re-adds it to album without re-downloading or re-uploading bytes
        fake_icloud.photos.albums["Favorites"] = [fav1, fav2]
        run4 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run4["favorites_found"] == 2
        assert run4["readded_count"] == 1
        assert run4["uploaded_count"] == 0
        assert run4["skipped_count"] == 1
        assert fav2.download_calls == 1
        assert db.get_asset("id-2")["is_favorite"] == 1
        assert db.get_asset("id-2")["in_album"] == 1
        assert len(fake_gphotos.add_calls) == 1
        assert len(fake_gphotos.album_items[alb_id]) == 2
    finally:
        db.close()


def test_web_app_status_and_settings_smoke(tmp_path: Path) -> None:
    app = create_app(tmp_path / "webdata")
    with TestClient(app) as client:
        html_resp = client.get("/")
        assert html_resp.status_code == 200
        assert "iPhone Favorites" in html_resp.text
        assert "no-store" in html_resp.headers.get("cache-control", "")

        status_resp = client.get("/api/status")
        assert status_resp.status_code == 200
        body = status_resp.json()
        assert "app_version" in body
        assert body["icloud"]["connected"] is False
        assert body["google"]["connected"] is False
        assert body["settings"]["album_name"] == "iPhone Favorites"

        upd = client.post(
            "/api/settings",
            json={
                "album_name": "My Favorites",
                "remove_unfavorited_from_album": False,
                "include_shared_library": True,
                "include_live_photo_videos": True,
                "auto_sync_enabled": True,
                "auto_sync_interval_minutes": 15,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["settings"]["album_name"] == "My Favorites"

        after = client.get("/api/status").json()
        assert after["settings"]["album_name"] == "My Favorites"
        assert after["settings"]["auto_sync_interval_minutes"] == 15

        bad_secret = client.post(
            "/api/google/client-secret",
            json={"client_secret_json": "{}"},
        )
        assert bad_secret.status_code == 400

        good_secret = client.post(
            "/api/google/client-secret",
            json={
                "client_secret_json": '{"installed":{"client_id":"cid","client_secret":"csec"}}'
            },
        )
        assert good_secret.status_code == 200
        assert client.get("/api/status").json()["google"]["client_configured"] is True


def test_web_app_access_token_protection(tmp_path: Path) -> None:
    app = create_app(tmp_path / "tokdata", access_token="s3cr3t")
    with TestClient(app, follow_redirects=False) as client:
        unauth_api = client.get("/api/status")
        assert unauth_api.status_code == 401

        # Root serves PWA shell with login screen; /api/auth/check reports unauthenticated
        html_shell = client.get("/")
        assert html_shell.status_code == 200
        assert "FavSync" in html_shell.text
        auth_check = client.get("/api/auth/check").json()
        assert auth_check == {
            "authenticated": False,
            "auth_required": True,
            "password_configured": False,
        }

        auth_redirect = client.get("/?token=s3cr3t")
        assert auth_redirect.status_code == 302
        assert auth_redirect.cookies.get("favsync_token") == "s3cr3t"

        authed_api = client.get("/api/status")
        assert authed_api.status_code == 200
        assert authed_api.json()["settings"]["album_name"] == "iPhone Favorites"


def test_web_app_password_login_schedule_and_assets_api(tmp_path: Path) -> None:
    app = create_app(tmp_path / "pwdata")
    with TestClient(app) as client:
        # Initially no auth required
        assert client.get("/api/auth/check").json()["auth_required"] is False

        # Set a custom dashboard password
        set_pw = client.post("/api/auth/password", json={"new_password": "secret-pass-123"})
        assert set_pw.status_code == 200
        assert set_pw.json()["password_configured"] is True

        # Toggle schedule one-tap
        t1 = client.post("/api/schedule/toggle", json={})
        assert t1.status_code == 200
        assert t1.json()["settings"]["auto_sync_enabled"] is True
        t2 = client.post("/api/schedule/toggle", json={"enabled": False})
        assert t2.status_code == 200
        assert t2.json()["settings"]["auto_sync_enabled"] is False

        # Seed an asset and query via /api/assets
        app.state.runtime.db.upsert_asset(
            icloud_id="a1",
            filename="sunset_photo.HEIC",
            item_type="image",
            asset_date="2026-12-10T12:00:00+00:00",
            size_bytes=2048,
            sha256="shaa1",
            google_media_item_id="gp-a1",
            google_product_url="https://photos.google.com/lr/photo/gp-a1",
            album_id="alb-1",
            in_album=True,
            is_favorite=True,
        )
        assets_resp = client.get("/api/assets?q=sunset&status=in_album")
        assert assets_resp.status_code == 200
        assert assets_resp.json()["total_matching"] == 1

        # Logout and verify protected API requires login
        client.post("/api/auth/logout")
        assert client.get("/api/status").status_code == 401
        assert client.post("/api/auth/login", json={"password": "wrong"}).status_code == 401
        assert client.post("/api/auth/login", json={"password": "secret-pass-123"}).status_code == 200
        assert client.get("/api/status").status_code == 200


def test_sync_bypasses_indexing_gate_and_skips_unfavorite_removal(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    data_dir = ensure_data_dirs(tmp_path / "data")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    engine = SyncEngine(db, secret_store, data_dir)

    fav1 = FakePhotoAsset("id-1", "IMG_0001.HEIC", b"fav-1-bytes")
    fav2 = FakePhotoAsset("id-2", "IMG_0002.HEIC", b"fav-2-bytes")
    fake_gphotos = FakeGooglePhotosClient()

    class UnindexedPhotosContainer:
        @property
        def albums(self) -> dict[str, Any]:
            raise PyiCloudServiceNotActivatedException(
                "iCloud Photo Library not finished indexing. Please try again in a few minutes."
            )

    class UnindexedICloudService:
        def __init__(self) -> None:
            self.photos = UnindexedPhotosContainer()

    class FallbackRootLib:
        def __init__(self) -> None:
            self.albums = {"Favorites": [fav1]}

    try:
        # Pre-seed both fav1 and fav2 as already synced & favorited
        alb_id = fake_gphotos.ensure_album("iPhone Favorites")
        db.set_setting("album_id:iPhone Favorites", alb_id)
        db.upsert_asset(
            icloud_id="id-1",
            filename="IMG_0001.HEIC",
            item_type="image",
            asset_date="2026-12-10T12:00:00+00:00",
            size_bytes=len(fav1.data),
            sha256="sha-1",
            google_media_item_id="gp-1",
            google_product_url="https://photos.google.com/lr/photo/gp-1",
            album_id=alb_id,
            in_album=True,
            is_favorite=True,
        )
        db.upsert_asset(
            icloud_id="id-2",
            filename="IMG_0002.HEIC",
            item_type="image",
            asset_date="2026-12-10T12:00:00+00:00",
            size_bytes=len(fav2.data),
            sha256="sha-2",
            google_media_item_id="gp-2",
            google_product_url="https://photos.google.com/lr/photo/gp-2",
            album_id=alb_id,
            in_album=True,
            is_favorite=True,
        )
        fake_gphotos.album_items[alb_id] = ["gp-1", "gp-2"]

        monkeypatch.setattr(
            icloud_client_mod,
            "_build_unindexed_root_library",
            lambda _photos: FallbackRootLib(),
        )

        logs: list[str] = []
        run = engine.run_sync(
            icloud_service=UnindexedICloudService(),
            gphotos_client=fake_gphotos,
            progress_cb=logs.append,
        )
        assert run["status"] == "succeeded"
        assert run["favorites_found"] == 1
        assert run["removed_from_album_count"] == 0
        assert db.get_asset("id-2")["is_favorite"] == 1
        assert db.get_asset("id-2")["in_album"] == 1
        assert fake_gphotos.remove_calls == []
        assert any("bypassing indexing gate" in line for line in logs)
    finally:
        db.close()


def test_status_endpoint_non_blocking_while_icloud_lock_held(tmp_path: Path) -> None:
    locked = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        with icloud_client_mod.ICLOUD_LOCK:
            locked.set()
            release.wait(timeout=5.0)

    holder = threading.Thread(target=hold_lock, daemon=True)
    holder.start()
    assert locked.wait(timeout=2.0)

    try:
        app = create_app(tmp_path / "locktest")
        with TestClient(app) as client:
            resp = client.get("/api/status", timeout=2.0)
            assert resp.status_code == 200
            assert "icloud" in resp.json()
    finally:
        release.set()
        holder.join(timeout=2.0)


def test_sync_engine_cooperative_cancel_stops_cleanly(tmp_path: Path) -> None:
    data_dir = ensure_data_dirs(tmp_path / "canceldata")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    engine = SyncEngine(db, secret_store, data_dir)

    fav1 = FakePhotoAsset("id-1", "IMG_0001.HEIC", b"fav-1-bytes")
    fav2 = FakePhotoAsset("id-2", "IMG_0002.HEIC", b"fav-2-bytes")
    fav3 = FakePhotoAsset("id-3", "IMG_0003.HEIC", b"fav-3-bytes")
    fake_icloud = FakeICloudService([fav1, fav2, fav3], [fav1, fav2, fav3])
    fake_gphotos = FakeGooglePhotosClient()

    try:
        # Pre-seed fav3 as already synced & favorited so we verify cancel does not unfavorite it
        alb_id = fake_gphotos.ensure_album("iPhone Favorites")
        db.set_setting("album_id:iPhone Favorites", alb_id)
        db.upsert_asset(
            icloud_id="id-3",
            filename="IMG_0003.HEIC",
            item_type="image",
            asset_date="2026-12-10T12:00:00+00:00",
            size_bytes=len(fav3.data),
            sha256="sha-3",
            google_media_item_id="gp-3",
            google_product_url="https://photos.google.com/lr/photo/gp-3",
            album_id=alb_id,
            in_album=True,
            is_favorite=True,
        )
        fake_gphotos.album_items[alb_id] = ["gp-3"]

        cancel_event = threading.Event()
        progress_updates: list[tuple[int, int | None, str]] = []

        def on_detail(cur: int, tot: int | None, name: str) -> None:
            progress_updates.append((cur, tot, name))
            if cur >= 1:
                cancel_event.set()

        run = engine.run_sync(
            icloud_service=fake_icloud,
            gphotos_client=fake_gphotos,
            cancel_event=cancel_event,
            progress_detail_cb=on_detail,
        )
        assert run["status"] == "stopped"
        assert run["favorites_found"] == 1
        assert run["uploaded_count"] == 1
        assert run["removed_from_album_count"] == 0
        # fav3 was NOT visited before cancel, so it must stay favorited & in album
        assert db.get_asset("id-3")["is_favorite"] == 1
        assert db.get_asset("id-3")["in_album"] == 1
        assert progress_updates[0] == (0, 3, "Scanning Favorites...")
    finally:
        db.close()


def _make_ck_asset(
    asset_id: str,
    master_id: str,
    *,
    is_favorite: int = 0,
    is_hidden: int = 0,
    is_deleted: int = 0,
    asset_date_ms: int = 1765000000000,
) -> Any:
    from pyicloud.common.cloudkit import CKRecord

    return CKRecord.model_validate(
        {
            "recordName": asset_id,
            "recordType": "CPLAsset",
            "fields": {
                "masterRef": {
                    "value": {"recordName": master_id, "action": "DELETE_SELF"},
                    "type": "REFERENCE",
                },
                "isFavorite": {"value": is_favorite, "type": "INT64"},
                "isHidden": {"value": is_hidden, "type": "INT64"},
                "isDeleted": {"value": is_deleted, "type": "INT64"},
                "assetDate": {"value": asset_date_ms, "type": "TIMESTAMP"},
            },
        }
    )


def _make_ck_master(
    master_id: str,
    filename: str,
    *,
    item_type: str = "public.heic",
    orig_size: int = 1024,
    orig_url: str | None = None,
    med_type: str | None = None,
    med_size: int | None = None,
    med_url: str | None = None,
) -> Any:
    import base64
    from pyicloud.common.cloudkit import CKRecord

    fields: dict[str, Any] = {
        "filenameEnc": {
            "value": base64.b64encode(filename.encode("utf-8")).decode("ascii"),
            "type": "ENCRYPTED_BYTES",
        },
        "itemType": {"value": item_type, "type": "STRING"},
        "resOriginalFileType": {"value": item_type, "type": "STRING"},
    }
    if orig_url is not None:
        fields["resOriginalRes"] = {
            "value": {"size": orig_size, "downloadURL": orig_url},
            "type": "ASSETID",
        }
    if med_type is not None:
        fields["resJPEGMedFileType"] = {"value": med_type, "type": "STRING"}
    if med_url is not None:
        fields["resJPEGMedRes"] = {
            "value": {"size": med_size, "downloadURL": med_url},
            "type": "ASSETID",
        }
    return CKRecord.model_validate(
        {
            "recordName": master_id,
            "recordType": "CPLMaster",
            "fields": fields,
        }
    )


def _ck_start_rank(query: Any) -> int:
    for flt in getattr(query, "filterBy", None) or []:
        if getattr(flt, "fieldName", None) == "startRank":
            return int(flt.fieldValue.value)
    return 0


def test_cloudkit_full_library_scan_discovers_unindexed_favorites(tmp_path: Path) -> None:
    from pyicloud.common.cloudkit import CKLookupResponse, CKQueryResponse
    from pyicloud.services.photos.constants import ObjectTypeEnum
    from pyicloud.services.photos.service import PhotoLibrary

    class _DummySession:
        pass

    scan_records = [
        _make_ck_asset("asset-synced", "master-synced", is_favorite=1, asset_date_ms=1765000001000),
        _make_ck_master("master-synced", "IMG_SYNCED.HEIC"),
        _make_ck_asset("asset-missed", "master-missed", is_favorite=1, asset_date_ms=1765000002000),
        _make_ck_master("master-missed", "IMG_MISSED.HEIC"),
        _make_ck_asset("asset-hidden", "master-hidden", is_favorite=1, is_hidden=1),
        _make_ck_master("master-hidden", "IMG_HIDDEN.HEIC"),
        _make_ck_asset("asset-deleted", "master-deleted", is_favorite=1, is_deleted=1),
        _make_ck_master("master-deleted", "IMG_DELETED.HEIC"),
        _make_ck_asset("asset-nonfav", "master-nonfav", is_favorite=0),
        _make_ck_master("master-nonfav", "IMG_NONFAV.HEIC"),
    ]
    full_masters = {
        "master-missed": _make_ck_master(
            "master-missed",
            "IMG_MISSED.HEIC",
            orig_size=2048,
            orig_url="https://example.test/missed.heic",
        ),
    }

    lookup_calls: list[str] = []

    class _FakeCKClient:
        def batch_count(self, *, container_id: str, zone_id: dict[str, str]) -> int:
            if container_id == ObjectTypeEnum.ALL.value:
                return 95
            return 0

        def query(
            self,
            *,
            query: Any,
            zone_id: Any,
            results_limit: int | None = None,
            continuation: str | None = None,
            desired_keys: list[str] | None = None,
        ) -> CKQueryResponse:
            start_rank = _ck_start_rank(query)
            if start_rank == 0:
                return CKQueryResponse(records=scan_records[:6])
            if start_rank == 90:
                return CKQueryResponse(records=scan_records[4:])
            return CKQueryResponse(records=[])

        def lookup(
            self,
            *,
            record_names: list[str],
            zone_id: Any,
            desired_keys: list[str] | None = None,
        ) -> CKLookupResponse:
            lookup_calls.extend(record_names)
            return CKLookupResponse(
                records=[full_masters[name] for name in record_names if name in full_masters]
            )

        def download_asset_bytes(self, url: str) -> bytes:
            assert url == "https://example.test/missed.heic"
            return b"missed-heic-bytes"

    class _FakeTypedPhotosService:
        def __init__(self) -> None:
            self.session = _DummySession()
            self.params: dict[str, str] = {}
            self.service_endpoint = "https://ck.example.test"
            self._private_client = _FakeCKClient()
            self.private_client = self._private_client
            self._shared_client = None
            root_lib = PhotoLibrary(
                self,  # type: ignore[arg-type]
                client=self._private_client,  # type: ignore[arg-type]
                scope="private",
                check_indexing=False,
            )
            self.libraries = {"private": root_lib}
            # Smart album is intentionally empty to prove full CloudKit scan finds missed items.
            self.albums = {"Favorites": []}

    class _FakeTypedICloud:
        def __init__(self) -> None:
            self.photos = _FakeTypedPhotosService()

    data_dir = ensure_data_dirs(tmp_path / "cloudkit_scan")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    fake_gphotos = FakeGooglePhotosClient()
    engine = SyncEngine(db, secret_store, data_dir)

    try:
        alb_id = fake_gphotos.ensure_album("iPhone Favorites")
        db.set_setting("album_id:iPhone Favorites", alb_id)
        db.upsert_asset(
            icloud_id="asset-synced",
            filename="IMG_SYNCED.HEIC",
            item_type="image",
            asset_date="2026-12-06T00:00:00+00:00",
            size_bytes=1000,
            sha256="sha-synced",
            google_media_item_id="gp-synced",
            google_product_url="https://photos.google.com/lr/photo/gp-synced",
            album_id=alb_id,
            in_album=True,
            is_favorite=True,
        )
        fake_gphotos.album_items[alb_id] = ["gp-synced"]

        run = engine.run_sync(
            icloud_service=_FakeTypedICloud(),
            gphotos_client=fake_gphotos,
        )
        assert run["status"] == "succeeded"
        assert run["favorites_found"] == 2
        assert run["uploaded_count"] == 1
        assert run["skipped_count"] == 1
        assert run["error_count"] == 0
        assert lookup_calls == ["master-missed"]
        assert "master-synced" not in lookup_calls

        missed_row = db.get_asset("asset-missed")
        assert missed_row is not None
        assert missed_row["filename"] == "IMG_MISSED.HEIC"
        assert db.get_asset("asset-synced")["is_favorite"] == 1
        assert db.get_asset("asset-hidden") is None
        assert db.get_asset("asset-deleted") is None
    finally:
        db.close()


def test_oversized_jxl_photo_falls_back_to_medium_jpeg(tmp_path: Path) -> None:
    from pyicloud.common.cloudkit import CKLookupResponse, CKQueryResponse
    from pyicloud.services.photos.constants import ObjectTypeEnum
    from pyicloud.services.photos.service import PhotoLibrary

    class _DummySession:
        pass

    downloaded_urls: list[str] = []
    scan_records = [
        _make_ck_asset("asset-jxl", "master-jxl", is_favorite=1),
        _make_ck_master("master-jxl", "Hass_Test_120241209.jxl", item_type="public.jpeg-xl"),
    ]
    full_master = _make_ck_master(
        "master-jxl",
        "Hass_Test_120241209.jxl",
        item_type="public.jpeg-xl",
        orig_size=209885474,
        orig_url="https://example.test/hass-orig.jxl",
        med_type="public.jpeg",
        med_size=855014,
        med_url="https://example.test/hass-med.jpg",
    )

    class _FakeCKClient:
        def batch_count(self, *, container_id: str, zone_id: dict[str, str]) -> int:
            return 1 if container_id == ObjectTypeEnum.ALL.value else 0

        def query(self, **kwargs: Any) -> CKQueryResponse:
            return CKQueryResponse(records=scan_records if _ck_start_rank(kwargs["query"]) == 0 else [])

        def lookup(self, *, record_names: list[str], **kwargs: Any) -> CKLookupResponse:
            return CKLookupResponse(records=[full_master] if "master-jxl" in record_names else [])

        def download_asset_bytes(self, url: str) -> bytes:
            downloaded_urls.append(url)
            return b"rendered-jpeg-bytes"

    class _FakeTypedPhotosService:
        def __init__(self) -> None:
            self.session = _DummySession()
            self.params: dict[str, str] = {}
            self.service_endpoint = "https://ck.example.test"
            self._private_client = _FakeCKClient()
            self.private_client = self._private_client
            self._shared_client = None
            root_lib = PhotoLibrary(
                self,  # type: ignore[arg-type]
                client=self._private_client,  # type: ignore[arg-type]
                scope="private",
                check_indexing=False,
            )
            self.libraries = {"private": root_lib}
            self.albums = {"Favorites": []}

    class _FakeTypedICloud:
        def __init__(self) -> None:
            self.photos = _FakeTypedPhotosService()

    data_dir = ensure_data_dirs(tmp_path / "jxl_fallback")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    fake_gphotos = FakeGooglePhotosClient()
    engine = SyncEngine(db, secret_store, data_dir)

    try:
        run = engine.run_sync(
            icloud_service=_FakeTypedICloud(),
            gphotos_client=fake_gphotos,
        )
        assert run["status"] == "succeeded"
        assert run["favorites_found"] == 1
        assert run["uploaded_count"] == 1
        assert run["error_count"] == 0
        assert downloaded_urls == ["https://example.test/hass-med.jpg"]

        row = db.get_asset("asset-jxl")
        assert row is not None
        assert row["filename"] == "Hass_Test_120241209.JPG"
        assert row["item_type"] == "image"
        assert row["size_bytes"] == 855014
        assert row["in_album"] == 1
    finally:
        db.close()


def test_expired_cdn_410_download_url_refreshes_and_retries_cleanly(tmp_path: Path) -> None:
    from pyicloud.common.cloudkit import CKLookupResponse, CKQueryResponse
    from pyicloud.services.photos import PhotosApiError
    from pyicloud.services.photos.constants import ObjectTypeEnum
    from pyicloud.services.photos.service import PhotoLibrary

    class _DummySession:
        pass

    download_calls: list[str] = []
    scan_records = [
        _make_ck_asset("asset-410", "master-410", is_favorite=1),
        _make_ck_master(
            "master-410",
            "IMG_410.HEIC",
            orig_size=4096,
            orig_url="https://cvws-h2.icloud-content.com/B/expired/${f}",
        ),
    ]
    fresh_master = _make_ck_master(
        "master-410",
        "IMG_410.HEIC",
        orig_size=4096,
        orig_url="https://cvws-h2.icloud-content.com/B/fresh/${f}",
    )

    class _FakeCKClient:
        def batch_count(self, *, container_id: str, zone_id: dict[str, str]) -> int:
            return 1 if container_id == ObjectTypeEnum.ALL.value else 0

        def query(self, **kwargs: Any) -> CKQueryResponse:
            return CKQueryResponse(
                records=scan_records if _ck_start_rank(kwargs["query"]) == 0 else []
            )

        def lookup(self, *, record_names: list[str], **kwargs: Any) -> CKLookupResponse:
            return CKLookupResponse(records=[fresh_master] if "master-410" in record_names else [])

        def download_asset_bytes(self, url: str) -> bytes:
            download_calls.append(url)
            if "expired" in url:
                raise PhotosApiError(
                    "Apple no longer serves cvws-h2.icloud-content.com/B/expired/${f}. "
                    "This endpoint appears to have been withdrawn, which means pyicloud needs updating "
                    "rather than that your request was wrong. (410)"
                )
            return b"fresh-heic-bytes"

    class _FakeTypedPhotosService:
        def __init__(self) -> None:
            self.session = _DummySession()
            self.params: dict[str, str] = {}
            self.service_endpoint = "https://ck.example.test"
            self._private_client = _FakeCKClient()
            self.private_client = self._private_client
            self._shared_client = None
            root_lib = PhotoLibrary(
                self,  # type: ignore[arg-type]
                client=self._private_client,  # type: ignore[arg-type]
                scope="private",
                check_indexing=False,
            )
            self.libraries = {"private": root_lib}
            self.albums = {"Favorites": []}

    class _FakeTypedICloud:
        def __init__(self) -> None:
            self.photos = _FakeTypedPhotosService()

    data_dir = ensure_data_dirs(tmp_path / "cdn_410_retry")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    fake_gphotos = FakeGooglePhotosClient()
    engine = SyncEngine(db, secret_store, data_dir)

    try:
        run = engine.run_sync(
            icloud_service=_FakeTypedICloud(),
            gphotos_client=fake_gphotos,
        )
        assert run["status"] == "succeeded"
        assert run["favorites_found"] == 1
        assert run["uploaded_count"] == 1
        assert run["error_count"] == 0
        assert download_calls == [
            "https://cvws-h2.icloud-content.com/B/expired/${f}",
            "https://cvws-h2.icloud-content.com/B/fresh/${f}",
        ]
        assert db.get_asset("asset-410") is not None
        assert db.count_assets()["errors"] == 0
    finally:
        db.close()


def test_multi_album_sync_deduplicates_with_favorites_and_updates_album_list(
    tmp_path: Path,
) -> None:
    class _FakeUserAlbum:
        def __init__(self, album_id: str, name: str, photos: list[FakePhotoAsset]) -> None:
            self.id = album_id
            self.name = name
            self.fullname = name
            self._photos = photos

        def __iter__(self) -> Any:
            return iter(self._photos)

        def __len__(self) -> int:
            return len(self._photos)

    data_dir = ensure_data_dirs(tmp_path / "multi_album")
    db = StateDB(data_dir / "state.db")
    secret_store = SecretStore(data_dir)
    fake_gphotos = FakeGooglePhotosClient()
    engine = SyncEngine(db, secret_store, data_dir)

    shared_fav = FakePhotoAsset("id-shared", "SHARED.HEIC", b"shared-bytes")
    album_only = FakePhotoAsset("id-milo", "MILO.JPG", b"milo-bytes")
    unselected_photo = FakePhotoAsset("id-other", "OTHER.JPG", b"other-bytes")

    milo_album = _FakeUserAlbum("alb-milo-uuid", "Milo", [shared_fav, album_only])
    other_album = _FakeUserAlbum("alb-other-uuid", "Other", [unselected_photo])

    fake_icloud = FakeICloudService([shared_fav, album_only, unselected_photo], [shared_fav])
    fake_icloud.photos.albums["Milo"] = milo_album
    fake_icloud.photos.albums["Other"] = other_album

    try:
        settings = db.load_sync_settings()
        settings.selected_icloud_albums = ["alb-milo-uuid"]
        settings.remove_unfavorited_from_album = True
        db.save_sync_settings(settings)

        run1 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run1["status"] == "succeeded"
        assert run1["error_count"] == 0
        # Album list automatically updated on sync
        cached_albums, updated_at = db.load_icloud_albums()
        assert updated_at is not None
        assert {a["id"] for a in cached_albums} == {"alb-milo-uuid", "alb-other-uuid"}

        # Shared photo uploaded once, linked to both Favorites & Milo; album-only uploaded once
        assert run1["uploaded_count"] == 2
        assert run1["readded_count"] == 1
        assert db.get_asset("id-shared")["is_favorite"] == 1
        assert db.get_asset("id-milo")["is_favorite"] == 0
        assert db.get_asset("id-other") is None

        fav_alb_id = db.get_setting("album_id:iPhone Favorites")
        milo_alb_id = db.get_setting("album_id:Milo")
        assert fav_alb_id is not None and milo_alb_id is not None
        assert len(fake_gphotos.album_items[fav_alb_id]) == 1
        assert len(fake_gphotos.album_items[milo_alb_id]) == 2
        assert db.count_assets()["in_album"] == 2
        assert db.count_assets()["unfavorited"] == 0
        milo_query = db.query_assets(search="MILO")["items"]
        assert milo_query and milo_query[0]["album_names"] == "Milo"

        # Remove album_only from Milo on iCloud -> removed from Google album Milo only
        milo_album._photos = [shared_fav]
        run2 = engine.run_sync(icloud_service=fake_icloud, gphotos_client=fake_gphotos)
        assert run2["status"] == "succeeded"
        assert run2["removed_from_album_count"] == 1
        assert len(fake_gphotos.album_items[milo_alb_id]) == 1
        assert len(fake_gphotos.album_items[fav_alb_id]) == 1
        assert db.get_album_membership("alb-milo-uuid", "id-milo") is None
        assert db.get_album_membership("alb-milo-uuid", "id-shared") is not None
    finally:
        db.close()
