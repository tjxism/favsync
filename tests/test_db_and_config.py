"""Tests for SecretStore encryption/permissions and StateDB CRUD."""

from __future__ import annotations

import stat
from pathlib import Path

from favsync.config import (
    SecretStore,
    SyncSettings,
    ensure_data_dirs,
    hash_password,
    verify_password,
)
from favsync.db import StateDB


def test_secret_store_encryption_and_permissions(tmp_path: Path) -> None:
    data_dir = ensure_data_dirs(tmp_path / "data")
    assert stat.S_IMODE(data_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((data_dir / "icloud_session").stat().st_mode) == 0o700

    store = SecretStore(data_dir)
    assert store.load() == {}

    store.update(icloud_apple_id="user@icloud.com", icloud_password="super-secret-password")
    assert stat.S_IMODE(store.key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.secrets_path.stat().st_mode) == 0o600

    raw_ciphertext = store.secrets_path.read_bytes()
    assert b"super-secret-password" not in raw_ciphertext
    assert b"user@icloud.com" not in raw_ciphertext

    reloaded = SecretStore(data_dir).load()
    assert reloaded == {
        "icloud_apple_id": "user@icloud.com",
        "icloud_password": "super-secret-password",
    }

    store.delete("icloud_password")
    assert SecretStore(data_dir).load() == {"icloud_apple_id": "user@icloud.com"}


def test_state_db_settings_assets_and_runs(tmp_path: Path) -> None:
    db = StateDB(tmp_path / "state.db")
    try:
        defaults = db.load_sync_settings()
        assert defaults.album_name == "iPhone Favorites"
        assert defaults.remove_unfavorited_from_album is True

        updated = SyncSettings(
            album_name="Favs",
            remove_unfavorited_from_album=False,
            include_shared_library=True,
            include_live_photo_videos=True,
            auto_sync_enabled=True,
            auto_sync_interval_minutes=30,
        )
        db.save_sync_settings(updated)
        assert db.load_sync_settings() == updated

        row = db.upsert_asset(
            icloud_id="photo-1",
            filename="IMG_0001.HEIC",
            item_type="image",
            asset_date="2026-12-01T10:00:00+00:00",
            size_bytes=12345,
            sha256="abc123",
            google_media_item_id="gp-1",
            google_product_url="https://photos.google.com/lr/photo/gp-1",
            album_id="alb-1",
            in_album=True,
            is_favorite=True,
        )
        assert row["icloud_id"] == "photo-1"
        assert row["in_album"] == 1
        assert row["is_favorite"] == 1
        assert db.get_asset_by_sha256("abc123")["icloud_id"] == "photo-1"

        # Verify get_favorites_not_in and mark_unfavorited
        missing = db.get_favorites_not_in(set())
        assert [m["icloud_id"] for m in missing] == ["photo-1"]

        db.mark_unfavorited("photo-1", removed_from_album=True)
        after = db.get_asset("photo-1")
        assert after["is_favorite"] == 0
        assert after["in_album"] == 0
        assert db.get_favorites_not_in(set()) == []

        # Verify sync runs lifecycle
        run_id = db.create_run(status="running")
        finished = db.finish_run(
            run_id,
            status="succeeded",
            favorites_found=3,
            uploaded_count=2,
            readded_count=0,
            skipped_count=1,
            removed_from_album_count=0,
            error_count=0,
            summary="Done",
        )
        assert finished["status"] == "succeeded"
        assert finished["uploaded_count"] == 2
        assert db.get_last_run()["id"] == run_id
        assert db.count_assets() == {
            "total_synced": 1,
            "active_favorites": 0,
            "in_album": 0,
            "unfavorited": 1,
            "errors": 0,
        }

        # Verify query_assets search & filtering and sync_errors CRUD
        db.upsert_asset(
            icloud_id="photo-2",
            filename="vacation_beach.MOV",
            item_type="movie",
            asset_date="2026-12-02T10:00:00+00:00",
            size_bytes=55555,
            sha256="def456",
            google_media_item_id="gp-2",
            google_product_url="https://photos.google.com/lr/photo/gp-2",
            album_id="alb-1",
            in_album=True,
            is_favorite=True,
        )
        assert db.query_assets(status_filter="in_album")["total_matching"] == 1
        assert db.query_assets(status_filter="unfavorited")["total_matching"] == 1
        assert db.query_assets(search="BEACH", item_type="movie")["items"][0]["icloud_id"] == "photo-2"
        assert db.query_assets(search="BEACH", item_type="image")["total_matching"] == 0

        db.record_sync_error(run_id, "photo-3", "broken.HEIC", "Download timeout")
        assert db.count_assets()["errors"] == 1
        err_res = db.list_sync_errors(search="broken")
        assert err_res["total_matching"] == 1
        assert err_res["items"][0]["error_message"] == "Download timeout"
        assert db.clear_sync_errors() == 1
        assert db.count_assets()["errors"] == 0
    finally:
        db.close()


def test_password_hashing_and_verification() -> None:
    encoded = hash_password("my-nas-secret")
    assert encoded.startswith("pbkdf2_sha256$")
    assert verify_password("my-nas-secret", encoded) is True
    assert verify_password("wrong-password", encoded) is False
    assert verify_password("", encoded) is False
    assert verify_password("my-nas-secret", "invalid-format") is False


def test_sync_errors_deduplicated_and_auto_resolved_on_upsert(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    db = StateDB(db_path)
    try:
        run_id = db.create_run(status="running")
        db.record_sync_error(run_id, "photo-err", "IMG_ERR.HEIC", "First error")
        db.record_sync_error(run_id, "photo-err", "IMG_ERR.HEIC", "Second error")
        assert db.count_assets()["errors"] == 1
        err_list = db.list_sync_errors()
        assert err_list["total_matching"] == 1
        assert err_list["items"][0]["error_message"] == "Second error"

        db.upsert_asset(
            icloud_id="photo-err",
            filename="IMG_ERR.HEIC",
            item_type="image",
            asset_date="2026-12-15T00:00:00+00:00",
            size_bytes=2048,
            sha256="sha-err",
            google_media_item_id="gp-err",
            google_product_url="https://photos.google.com/lr/photo/gp-err",
            album_id="alb-1",
            in_album=True,
            is_favorite=True,
        )
        assert db.count_assets()["errors"] == 0

        # Simulate a legacy pre-existing error row already synced in synced_assets
        with db._lock:
            db._conn.execute(
                "INSERT INTO sync_errors (run_id, occurred_at, icloud_id, filename, error_message) "
                "VALUES (?, '2026-12-15T00:00:00+00:00', ?, 'IMG_ERR.HEIC', 'Legacy 410 error')",
                (run_id, "photo-err"),
            )
            db._conn.commit()
        assert db.count_assets()["errors"] == 1
    finally:
        db.close()

    reopened = StateDB(db_path)
    try:
        assert reopened.count_assets()["errors"] == 0
    finally:
        reopened.close()


def test_selected_albums_catalog_and_memberships_roundtrip(tmp_path: Path) -> None:
    db = StateDB(tmp_path / "state.db")
    try:
        s = SyncSettings.from_dict(
            {
                "album_name": "iPhone Favorites",
                "selected_icloud_albums": [" alb-1 ", "alb-2", "alb-1", ""],
            }
        )
        assert s.selected_icloud_albums == ["alb-1", "alb-2"]
        db.save_sync_settings(s)
        assert db.load_sync_settings().selected_icloud_albums == ["alb-1", "alb-2"]

        ts = db.save_icloud_albums(
            [
                {"id": "alb-1", "name": "Milo", "fullname": "Pets/Milo", "scope": "private"},
                {"id": "alb-2", "name": "Leica", "fullname": "Leica", "scope": "private"},
            ]
        )
        loaded, loaded_ts = db.load_icloud_albums()
        assert loaded_ts == ts
        assert [a["id"] for a in loaded] == ["alb-1", "alb-2"]

        db.upsert_album_membership(
            icloud_album_id="alb-1",
            asset_key="photo-a",
            icloud_album_name="Milo",
            google_album_id="gp-alb-milo",
            google_media_item_id="gp-media-a",
        )
        mem = db.get_album_membership("alb-1", "photo-a")
        assert mem is not None
        assert mem["google_album_id"] == "gp-alb-milo"
        assert db.get_album_memberships_not_in("alb-1", {"photo-a"}) == []
        assert len(db.get_album_memberships_not_in("alb-1", set())) == 1

        db.delete_album_membership("alb-1", "photo-a")
        assert db.get_album_membership("alb-1", "photo-a") is None
    finally:
        db.close()
