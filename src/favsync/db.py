"""SQLite persistence for settings, synced assets, and sync run history."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from favsync.config import SyncSettings


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synced_assets (
    icloud_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    item_type TEXT NOT NULL,
    asset_date TEXT,
    size_bytes INTEGER,
    sha256 TEXT,
    google_media_item_id TEXT NOT NULL,
    google_product_url TEXT,
    album_id TEXT,
    in_album INTEGER NOT NULL DEFAULT 0,
    is_favorite INTEGER NOT NULL DEFAULT 1,
    first_synced_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_synced_assets_sha256
    ON synced_assets(sha256);

CREATE INDEX IF NOT EXISTS idx_synced_assets_is_favorite
    ON synced_assets(is_favorite);

CREATE TABLE IF NOT EXISTS sync_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    favorites_found INTEGER DEFAULT 0,
    uploaded_count INTEGER DEFAULT 0,
    readded_count INTEGER DEFAULT 0,
    skipped_count INTEGER DEFAULT 0,
    removed_from_album_count INTEGER DEFAULT 0,
    error_count INTEGER DEFAULT 0,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS sync_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER,
    occurred_at TEXT NOT NULL,
    icloud_id TEXT,
    filename TEXT NOT NULL,
    error_message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_errors_occurred_at
    ON sync_errors(occurred_at);

CREATE TABLE IF NOT EXISTS album_memberships (
    icloud_album_id TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    icloud_album_name TEXT NOT NULL,
    google_album_id TEXT NOT NULL,
    google_media_item_id TEXT NOT NULL,
    added_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (icloud_album_id, asset_key)
);

CREATE INDEX IF NOT EXISTS idx_album_memberships_asset_key
    ON album_memberships(asset_key);
"""


class StateDB:
    """Thread-safe SQLite state database using WAL mode."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.execute(
                """
                DELETE FROM sync_errors
                WHERE icloud_id IS NOT NULL
                  AND icloud_id IN (SELECT icloud_id FROM synced_assets)
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    # --- Settings ---

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        """Return a raw string setting value by key."""
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE key = ?",
                (key,),
            ).fetchone()
            return str(row["value"]) if row is not None else default

    def set_setting(self, key: str, value: str) -> None:
        """Upsert a raw string setting key/value pair."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._conn.commit()

    def load_sync_settings(self) -> SyncSettings:
        """Load SyncSettings from the settings table."""
        raw_json = self.get_setting("sync_settings")
        if not raw_json:
            return SyncSettings()
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return SyncSettings()
        if not isinstance(data, dict):
            return SyncSettings()
        return SyncSettings.from_dict(data)

    def save_sync_settings(self, settings: SyncSettings) -> SyncSettings:
        """Persist SyncSettings to the settings table."""
        self.set_setting("sync_settings", json.dumps(settings.to_dict()))
        return settings

    # --- Synced Assets ---

    def get_asset(self, icloud_id: str) -> dict[str, Any] | None:
        """Fetch one synced asset by its icloud_id (asset_key)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM synced_assets WHERE icloud_id = ?",
                (icloud_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_all_synced_ids(self) -> set[str]:
        """Return all synced icloud_id keys stored in the database."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT icloud_id FROM synced_assets",
            ).fetchall()
            return {str(row[0]) for row in rows}

    def get_asset_by_sha256(self, sha256: str) -> dict[str, Any] | None:
        """Fetch an existing synced asset matching the given SHA-256 digest."""
        if not sha256:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM synced_assets WHERE sha256 = ? ORDER BY first_synced_at ASC LIMIT 1",
                (sha256,),
            ).fetchone()
            return dict(row) if row is not None else None

    def upsert_asset(
        self,
        *,
        icloud_id: str,
        filename: str,
        item_type: str,
        asset_date: str | None,
        size_bytes: int | None,
        sha256: str | None,
        google_media_item_id: str,
        google_product_url: str | None,
        album_id: str | None,
        in_album: bool,
        is_favorite: bool = True,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Insert or update a synced asset record."""
        ts = now_iso or utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO synced_assets (
                    icloud_id, filename, item_type, asset_date, size_bytes, sha256,
                    google_media_item_id, google_product_url, album_id,
                    in_album, is_favorite, first_synced_at, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(icloud_id) DO UPDATE SET
                    filename = excluded.filename,
                    item_type = excluded.item_type,
                    asset_date = excluded.asset_date,
                    size_bytes = excluded.size_bytes,
                    sha256 = COALESCE(excluded.sha256, synced_assets.sha256),
                    google_media_item_id = excluded.google_media_item_id,
                    google_product_url = COALESCE(excluded.google_product_url, synced_assets.google_product_url),
                    album_id = excluded.album_id,
                    in_album = excluded.in_album,
                    is_favorite = excluded.is_favorite,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    icloud_id,
                    filename,
                    item_type,
                    asset_date,
                    size_bytes,
                    sha256,
                    google_media_item_id,
                    google_product_url,
                    album_id,
                    1 if in_album else 0,
                    1 if is_favorite else 0,
                    ts,
                    ts,
                ),
            )
            self._conn.execute(
                "DELETE FROM sync_errors WHERE icloud_id = ?",
                (icloud_id,),
            )
            self._conn.commit()
        result = self.get_asset(icloud_id)
        assert result is not None
        return result

    def touch_favorite(
        self,
        icloud_id: str,
        *,
        album_id: str | None = None,
        in_album: bool | None = None,
        now_iso: str | None = None,
    ) -> None:
        """Update last_seen_at, is_favorite=1, and optionally album state."""
        ts = now_iso or utc_now_iso()
        with self._lock:
            if in_album is None:
                self._conn.execute(
                    """
                    UPDATE synced_assets
                    SET is_favorite = 1, last_seen_at = ?
                    WHERE icloud_id = ?
                    """,
                    (ts, icloud_id),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE synced_assets
                    SET is_favorite = 1, album_id = ?, in_album = ?, last_seen_at = ?
                    WHERE icloud_id = ?
                    """,
                    (album_id, 1 if in_album else 0, ts, icloud_id),
                )
            self._conn.execute(
                "DELETE FROM sync_errors WHERE icloud_id = ?",
                (icloud_id,),
            )
            self._conn.commit()

    def get_favorites_not_in(self, seen_ids: set[str]) -> list[dict[str, Any]]:
        """Return currently favorited DB records that are absent from seen_ids."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM synced_assets WHERE is_favorite = 1"
            ).fetchall()
            return [dict(r) for r in rows if r["icloud_id"] not in seen_ids]

    def has_active_favorite_with_google_id(
        self,
        google_media_item_id: str,
        *,
        album_id: str | None,
        excluding_icloud_ids: set[str] | None = None,
    ) -> bool:
        """Return True if another still-favorited row shares this Google mediaItem in the album."""
        excluded = excluding_icloud_ids or set()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT icloud_id FROM synced_assets
                WHERE google_media_item_id = ?
                  AND is_favorite = 1
                  AND in_album = 1
                  AND album_id = ?
                """,
                (google_media_item_id, album_id),
            ).fetchall()
            return any(r["icloud_id"] not in excluded for r in rows)

    def mark_unfavorited(
        self,
        icloud_id: str,
        *,
        removed_from_album: bool,
    ) -> None:
        """Mark an asset as no longer favorited and optionally cleared from album."""
        with self._lock:
            if removed_from_album:
                self._conn.execute(
                    """
                    UPDATE synced_assets
                    SET is_favorite = 0, in_album = 0
                    WHERE icloud_id = ?
                    """,
                    (icloud_id,),
                )
            else:
                self._conn.execute(
                    "UPDATE synced_assets SET is_favorite = 0 WHERE icloud_id = ?",
                    (icloud_id,),
                )
            self._conn.commit()

    def list_recent_assets(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recently synced assets ordered by last_seen_at descending."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM synced_assets
                ORDER BY last_seen_at DESC, first_synced_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def query_assets(
        self,
        *,
        search: str = "",
        status_filter: str = "all",
        item_type: str = "all",
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Search and filter synced assets with pagination."""
        clauses: list[str] = []
        params: list[Any] = []

        if status_filter == "in_album":
            clauses.append(
                "(in_album = 1 OR EXISTS (SELECT 1 FROM album_memberships m WHERE m.asset_key = synced_assets.icloud_id))"
            )
        elif status_filter == "active_favorites":
            clauses.append("is_favorite = 1")
        elif status_filter == "unfavorited":
            clauses.append(
                "(is_favorite = 0 AND NOT EXISTS (SELECT 1 FROM album_memberships m WHERE m.asset_key = synced_assets.icloud_id))"
            )

        if item_type in ("image", "movie"):
            clauses.append("item_type = ?")
            params.append(item_type)

        cleaned_search = search.strip().lower()
        if cleaned_search:
            escaped = (
                cleaned_search.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            clauses.append("LOWER(filename) LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            count_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM synced_assets {where_sql}",
                tuple(params),
            ).fetchone()
            total_matching = int(count_row["cnt"]) if count_row is not None else 0

            rows = self._conn.execute(
                f"""
                SELECT
                    synced_assets.*,
                    (
                        SELECT GROUP_CONCAT(DISTINCT m.icloud_album_name)
                        FROM album_memberships m
                        WHERE m.asset_key = synced_assets.icloud_id
                    ) AS album_names
                FROM synced_assets
                {where_sql}
                ORDER BY last_seen_at DESC, first_synced_at DESC
                LIMIT ? OFFSET ?
                """,
                tuple([*params, limit, offset]),
            ).fetchall()
            return {
                "items": [dict(r) for r in rows],
                "total_matching": total_matching,
            }

    def count_assets(self) -> dict[str, int]:
        """Return counts of total synced assets, active favorites, in-album, unfavorited, and errors."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_synced,
                    COALESCE(SUM(CASE WHEN is_favorite = 1 THEN 1 ELSE 0 END), 0) AS active_favorites,
                    COALESCE(SUM(CASE WHEN in_album = 1 OR EXISTS (
                        SELECT 1 FROM album_memberships m WHERE m.asset_key = synced_assets.icloud_id
                    ) THEN 1 ELSE 0 END), 0) AS in_album,
                    COALESCE(SUM(CASE WHEN is_favorite = 0 AND NOT EXISTS (
                        SELECT 1 FROM album_memberships m WHERE m.asset_key = synced_assets.icloud_id
                    ) THEN 1 ELSE 0 END), 0) AS unfavorited
                FROM synced_assets
                """
            ).fetchone()
            err_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM sync_errors"
            ).fetchone()
            return {
                "total_synced": int(row["total_synced"]),
                "active_favorites": int(row["active_favorites"]),
                "in_album": int(row["in_album"]),
                "unfavorited": int(row["unfavorited"]),
                "errors": int(err_row["cnt"]) if err_row is not None else 0,
            }

    # --- Sync Errors ---

    def record_sync_error(
        self,
        run_id: int | None,
        icloud_id: str | None,
        filename: str,
        error_message: str,
        *,
        occurred_at: str | None = None,
    ) -> None:
        """Persist a per-item sync error for troubleshooting in the UI."""
        ts = occurred_at or utc_now_iso()
        with self._lock:
            if icloud_id is not None:
                self._conn.execute(
                    "DELETE FROM sync_errors WHERE icloud_id = ?",
                    (icloud_id,),
                )
            self._conn.execute(
                """
                INSERT INTO sync_errors (run_id, occurred_at, icloud_id, filename, error_message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, ts, icloud_id, filename, error_message),
            )
            self._conn.commit()

    def list_sync_errors(
        self,
        limit: int = 100,
        search: str = "",
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return recorded sync errors newest-first with optional filename/message search."""
        clauses: list[str] = []
        params: list[Any] = []
        cleaned = search.strip().lower()
        if cleaned:
            escaped = (
                cleaned.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            clauses.append(
                "(LOWER(filename) LIKE ? ESCAPE '\\' OR LOWER(error_message) LIKE ? ESCAPE '\\')"
            )
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            count_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM sync_errors {where_sql}",
                tuple(params),
            ).fetchone()
            total_matching = int(count_row["cnt"]) if count_row is not None else 0
            rows = self._conn.execute(
                f"""
                SELECT * FROM sync_errors
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                tuple([*params, limit, offset]),
            ).fetchall()
            return {
                "items": [dict(r) for r in rows],
                "total_matching": total_matching,
            }

    def clear_sync_errors(self) -> int:
        """Delete all recorded sync errors and return count removed."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM sync_errors")
            self._conn.commit()
            return int(cur.rowcount)

    # --- Sync Runs ---

    def create_run(self, status: str = "running", started_at: str | None = None) -> int:
        """Insert a new sync_runs row and return its ID."""
        ts = started_at or utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO sync_runs (started_at, status) VALUES (?, ?)",
                (ts, status),
            )
            self._conn.commit()
            assert cur.lastrowid is not None
            return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        favorites_found: int,
        uploaded_count: int,
        readded_count: int,
        skipped_count: int,
        removed_from_album_count: int,
        error_count: int,
        summary: str,
        finished_at: str | None = None,
    ) -> dict[str, Any]:
        """Finalize a sync_runs record and return it."""
        ts = finished_at or utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE sync_runs
                SET finished_at = ?,
                    status = ?,
                    favorites_found = ?,
                    uploaded_count = ?,
                    readded_count = ?,
                    skipped_count = ?,
                    removed_from_album_count = ?,
                    error_count = ?,
                    summary = ?
                WHERE id = ?
                """,
                (
                    ts,
                    status,
                    favorites_found,
                    uploaded_count,
                    readded_count,
                    skipped_count,
                    removed_from_album_count,
                    error_count,
                    summary,
                    run_id,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM sync_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            assert row is not None
            return dict(row)

    def list_recent_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent sync runs newest-first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sync_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_last_run(self) -> dict[str, Any] | None:
        """Return the most recent sync run, if any."""
        runs = self.list_recent_runs(limit=1)
        return runs[0] if runs else None

    def cleanup_stale_running_runs(self) -> int:
        """Mark any leftover 'running' rows from an earlier process as failed/interrupted."""
        ts = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE sync_runs
                SET status = 'failed',
                    finished_at = ?,
                    summary = COALESCE(
                        summary,
                        'Interrupted by server restart (previously synced items were saved).'
                    )
                WHERE status = 'running'
                """,
                (ts,),
            )
            self._conn.commit()
            return int(cur.rowcount)

    # --- iCloud Album Catalog & Multi-Album Memberships ---

    def save_icloud_albums(
        self,
        albums: list[dict[str, Any]],
        *,
        updated_at: str | None = None,
    ) -> str:
        """Persist discovered iCloud user albums and return the update timestamp."""
        ts = updated_at or utc_now_iso()
        compact = [
            {
                "id": str(a.get("id") or ""),
                "name": str(a.get("name") or ""),
                "fullname": str(a.get("fullname") or a.get("name") or ""),
                "scope": str(a.get("scope") or "private"),
            }
            for a in albums
            if str(a.get("id") or "").strip()
        ]
        self.set_setting("icloud_albums_catalog", json.dumps(compact))
        self.set_setting("icloud_albums_updated_at", ts)
        return ts

    def load_icloud_albums(self) -> tuple[list[dict[str, Any]], str | None]:
        """Load cached iCloud user albums and last-updated timestamp."""
        raw = self.get_setting("icloud_albums_catalog")
        updated_at = self.get_setting("icloud_albums_updated_at")
        if not raw:
            return [], updated_at
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return [], updated_at
        if not isinstance(parsed, list):
            return [], updated_at
        return [item for item in parsed if isinstance(item, dict) and item.get("id")], updated_at

    def get_album_membership(
        self,
        icloud_album_id: str,
        asset_key: str,
    ) -> dict[str, Any] | None:
        """Fetch one synced album membership record."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM album_memberships
                WHERE icloud_album_id = ? AND asset_key = ?
                """,
                (icloud_album_id, asset_key),
            ).fetchone()
            return dict(row) if row is not None else None

    def upsert_album_membership(
        self,
        *,
        icloud_album_id: str,
        asset_key: str,
        icloud_album_name: str,
        google_album_id: str,
        google_media_item_id: str,
        now_iso: str | None = None,
    ) -> None:
        """Record that an asset is synced into a specific Google Photos album."""
        ts = now_iso or utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO album_memberships (
                    icloud_album_id, asset_key, icloud_album_name,
                    google_album_id, google_media_item_id, added_at, last_seen_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(icloud_album_id, asset_key) DO UPDATE SET
                    icloud_album_name = excluded.icloud_album_name,
                    google_album_id = excluded.google_album_id,
                    google_media_item_id = excluded.google_media_item_id,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    icloud_album_id,
                    asset_key,
                    icloud_album_name,
                    google_album_id,
                    google_media_item_id,
                    ts,
                    ts,
                ),
            )
            self._conn.execute(
                "DELETE FROM sync_errors WHERE icloud_id = ?",
                (asset_key,),
            )
            self._conn.commit()

    def touch_album_membership(
        self,
        icloud_album_id: str,
        asset_key: str,
        *,
        icloud_album_name: str | None = None,
        now_iso: str | None = None,
    ) -> None:
        """Update last_seen_at (and optional album name) for an existing membership."""
        ts = now_iso or utc_now_iso()
        with self._lock:
            if icloud_album_name is not None:
                self._conn.execute(
                    """
                    UPDATE album_memberships
                    SET icloud_album_name = ?, last_seen_at = ?
                    WHERE icloud_album_id = ? AND asset_key = ?
                    """,
                    (icloud_album_name, ts, icloud_album_id, asset_key),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE album_memberships
                    SET last_seen_at = ?
                    WHERE icloud_album_id = ? AND asset_key = ?
                    """,
                    (ts, icloud_album_id, asset_key),
                )
            self._conn.execute(
                "DELETE FROM sync_errors WHERE icloud_id = ?",
                (asset_key,),
            )
            self._conn.commit()

    def get_album_memberships_not_in(
        self,
        icloud_album_id: str,
        seen_asset_keys: set[str],
    ) -> list[dict[str, Any]]:
        """Return memberships for icloud_album_id whose asset_key is absent from seen_asset_keys."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM album_memberships WHERE icloud_album_id = ?",
                (icloud_album_id,),
            ).fetchall()
            return [dict(r) for r in rows if r["asset_key"] not in seen_asset_keys]

    def delete_album_membership(self, icloud_album_id: str, asset_key: str) -> None:
        """Delete one album membership row."""
        with self._lock:
            self._conn.execute(
                """
                DELETE FROM album_memberships
                WHERE icloud_album_id = ? AND asset_key = ?
                """,
                (icloud_album_id, asset_key),
            )
            self._conn.commit()

    def has_active_membership_with_google_id(
        self,
        icloud_album_id: str,
        google_media_item_id: str,
        *,
        google_album_id: str,
        excluding_asset_keys: set[str] | None = None,
    ) -> bool:
        """Return True if another asset in the same album shares this Google mediaItem."""
        excluded = excluding_asset_keys or set()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT asset_key FROM album_memberships
                WHERE icloud_album_id = ?
                  AND google_album_id = ?
                  AND google_media_item_id = ?
                """,
                (icloud_album_id, google_album_id, google_media_item_id),
            ).fetchall()
            return any(r["asset_key"] not in excluded for r in rows)
