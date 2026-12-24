"""Incremental sync engine from iCloud Favorites to Google Photos."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from favsync.config import SecretStore, get_icloud_cookie_dir
from favsync.db import StateDB
from favsync.gphotos_client import GooglePhotosAPIError, GooglePhotosClient
from favsync.icloud_client import (
    ICLOUD_LOCK,
    ICloudAuthError,
    ICloudAuthManager,
    discover_user_albums,
    download_favorite_bytes,
    estimate_favorites_total,
    iter_album_items,
    iter_favorite_items,
    supports_typed_cloudkit,
)


class SyncAlreadyRunningError(RuntimeError):
    """Raised when a sync is triggered while another sync holds the lock."""


class SyncEngine:
    """Orchestrates incremental synchronization of iCloud Favorites to Google Photos."""

    def __init__(
        self,
        db: StateDB,
        secret_store: SecretStore,
        data_dir: Path,
        *,
        auth_manager: ICloudAuthManager | None = None,
    ) -> None:
        self.db = db
        self.secret_store = secret_store
        self.data_dir = Path(data_dir)
        self.auth_manager = auth_manager or ICloudAuthManager()

    def run_sync(
        self,
        *,
        dry_run: bool = False,
        limit: int | None = None,
        progress_cb: Callable[[str], None] | None = None,
        progress_detail_cb: Callable[[int, int | None, str], None] | None = None,
        cancel_event: threading.Event | None = None,
        icloud_service: Any | None = None,
        gphotos_client: Any | None = None,
        album_name_override: str | None = None,
    ) -> dict[str, Any]:
        """Run a full or dry-run sync of iCloud Favorites to Google Photos."""

        def log(msg: str) -> None:
            if progress_cb is not None:
                progress_cb(msg)

        def report_progress(current: int, total: int | None, item_name: str) -> None:
            if progress_detail_cb is not None:
                progress_detail_cb(current, total, item_name)

        if not ICLOUD_LOCK.acquire(blocking=False):
            raise SyncAlreadyRunningError("A sync or iCloud login operation is already running.")

        run_id = self.db.create_run(status="dry_run" if dry_run else "running")
        favorites_found = 0
        uploaded_count = 0
        readded_count = 0
        skipped_count = 0
        removed_from_album_count = 0
        error_count = 0
        opened_icloud: Any | None = None

        try:
            settings = self.db.load_sync_settings()
            effective_album_name = (
                album_name_override if album_name_override is not None else settings.album_name
            ).strip()

            gphotos: Any | None = None
            album_id: str | None = None
            dry_run_album_id: str | None = None

            if not dry_run:
                gphotos = gphotos_client or GooglePhotosClient.from_secret_store(
                    self.secret_store
                )
                if effective_album_name:
                    cache_key = f"album_id:{effective_album_name}"
                    cached_id = self.db.get_setting(cache_key)
                    album_id = gphotos.ensure_album(
                        effective_album_name,
                        cached_album_id=cached_id,
                    )
                    self.db.set_setting(cache_key, album_id)
                    log(f"Target Google Photos album: '{effective_album_name}' ({album_id})")
                else:
                    log("Target album disabled; uploading to Google Photos library only.")
            else:
                if effective_album_name:
                    dry_run_album_id = self.db.get_setting(f"album_id:{effective_album_name}")
                    log(f"[DRY RUN] Target album: '{effective_album_name}'")
                else:
                    log("[DRY RUN] Target album disabled.")

            if icloud_service is not None:
                api = icloud_service
            else:
                log("Connecting to iCloud Photos...")
                opened_icloud = self.auth_manager.open_authenticated_service(
                    self.secret_store,
                    cookie_dir=get_icloud_cookie_dir(self.data_dir),
                )
                api = opened_icloud

            album_meta: list[dict[str, Any]] = []
            album_map: dict[str, Any] = {}
            try:
                album_meta, album_map = discover_user_albums(
                    api,
                    include_shared_library=settings.include_shared_library,
                )
                if album_meta or supports_typed_cloudkit(api):
                    self.db.save_icloud_albums(album_meta)
                    log(f"Updated iCloud album list ({len(album_meta)} album(s)).")
            except ICloudAuthError:
                raise
            except Exception as exc:
                log(f"Warning: could not refresh iCloud album list ({exc}).")

            log("Scanning iCloud Favorites...")
            seen_asset_keys: set[str] = set()
            partial_scan = False
            stopped_by_user = False

            if supports_typed_cloudkit(api):
                estimated_total: int | None = None
                report_progress(0, None, "Deep scanning iCloud library...")
            else:
                estimated_total = estimate_favorites_total(
                    api,
                    include_shared_library=settings.include_shared_library,
                )
                if limit is not None and estimated_total is not None:
                    estimated_total = min(limit, estimated_total)
                report_progress(0, estimated_total, "Scanning Favorites...")

            def on_indexing_bypassed(msg: str) -> None:
                nonlocal partial_scan
                partial_scan = True
                log(
                    f"{msg} Unfavorite album-removals are paused for safety while indexing state is not FINISHED."
                )

            def on_scan_progress(scanned: int, total_lib: int, label: str) -> None:
                report_progress(scanned, total_lib, label)

            def on_total_discovered(total_discovered: int) -> None:
                nonlocal estimated_total
                estimated_total = (
                    min(limit, total_discovered) if limit is not None else total_discovered
                )
                log(f"Discovered {total_discovered:,} iCloud Favorites across active library.")
                report_progress(0, estimated_total, f"Found {total_discovered:,} Favorites; syncing...")

            for item in iter_favorite_items(
                api,
                include_shared_library=settings.include_shared_library,
                include_live_photo_videos=settings.include_live_photo_videos,
                on_indexing_bypassed=on_indexing_bypassed,
                known_synced_ids=self.db.get_all_synced_ids(),
                cancel_event=cancel_event,
                scan_progress_cb=on_scan_progress,
                on_total_discovered=on_total_discovered,
            ):
                if cancel_event is not None and cancel_event.is_set():
                    partial_scan = True
                    stopped_by_user = True
                    log("Sync stopped by user request. Progress so far has been saved.")
                    break

                if limit is not None and favorites_found >= limit:
                    partial_scan = True
                    log(f"Reached item limit ({limit}); stopping scan early (partial scan).")
                    break

                seen_asset_keys.add(item.asset_key)
                favorites_found += 1
                report_progress(favorites_found, estimated_total, item.filename)

                try:
                    existing = self.db.get_asset(item.asset_key)
                    needs_upload = existing is None

                    if existing is not None:
                        if effective_album_name:
                            target_album = dry_run_album_id if dry_run else album_id
                            needs_album_add = (not existing["in_album"]) or (
                                target_album is not None
                                and existing["album_id"] != target_album
                            )
                            if needs_album_add:
                                if dry_run:
                                    readded_count += 1
                                    log(
                                        f"[DRY RUN] Would re-add '{item.filename}' to album '{effective_album_name}'."
                                    )
                                else:
                                    assert gphotos is not None and album_id is not None
                                    try:
                                        gphotos.add_to_album(
                                            album_id,
                                            [existing["google_media_item_id"]],
                                        )
                                        self.db.touch_favorite(
                                            item.asset_key,
                                            album_id=album_id,
                                            in_album=True,
                                        )
                                        readded_count += 1
                                        log(
                                            f"Re-added '{item.filename}' to album '{effective_album_name}'."
                                        )
                                    except GooglePhotosAPIError as exc:
                                        if exc.status_code in (400, 404):
                                            log(
                                                f"Existing Google Photos item for '{item.filename}' was deleted remotely; re-uploading."
                                            )
                                            needs_upload = True
                                        else:
                                            raise
                            else:
                                if not dry_run:
                                    self.db.touch_favorite(item.asset_key)
                                skipped_count += 1
                        else:
                            if not dry_run:
                                self.db.touch_favorite(item.asset_key)
                            skipped_count += 1

                    if needs_upload:
                        if dry_run:
                            uploaded_count += 1
                            log(
                                f"[DRY RUN] Would upload '{item.filename}' ({item.item_type}, key={item.asset_key})."
                            )
                            continue

                        assert gphotos is not None
                        log(
                            f"[{favorites_found}] Downloading '{item.filename}' from iCloud ({item.version_key})..."
                        )
                        data = download_favorite_bytes(item)
                        sha256 = hashlib.sha256(data).hexdigest()

                        dup = self.db.get_asset_by_sha256(sha256)
                        reused = False
                        if dup is not None:
                            try:
                                if album_id is not None:
                                    gphotos.add_to_album(
                                        album_id, [dup["google_media_item_id"]]
                                    )
                                self.db.upsert_asset(
                                    icloud_id=item.asset_key,
                                    filename=item.filename,
                                    item_type=item.item_type,
                                    asset_date=item.asset_date,
                                    size_bytes=(
                                        item.size_bytes
                                        if item.size_bytes is not None
                                        else len(data)
                                    ),
                                    sha256=sha256,
                                    google_media_item_id=dup["google_media_item_id"],
                                    google_product_url=dup.get("google_product_url"),
                                    album_id=album_id,
                                    in_album=bool(album_id),
                                    is_favorite=True,
                                )
                                if album_id is not None:
                                    readded_count += 1
                                else:
                                    skipped_count += 1
                                reused = True
                                log(
                                    f"Deduplicated '{item.filename}' against already-synced media item."
                                )
                            except GooglePhotosAPIError as exc:
                                if exc.status_code not in (400, 404):
                                    raise

                        if not reused:
                            log(f"Uploading '{item.filename}' ({len(data)} bytes) to Google Photos...")
                            upload_token = gphotos.upload_bytes(data, item.filename)
                            media_item = gphotos.create_media_item(
                                upload_token,
                                item.filename,
                                album_id=album_id,
                            )
                            self.db.upsert_asset(
                                icloud_id=item.asset_key,
                                filename=item.filename,
                                item_type=item.item_type,
                                asset_date=item.asset_date,
                                size_bytes=(
                                    item.size_bytes
                                    if item.size_bytes is not None
                                    else len(data)
                                ),
                                sha256=sha256,
                                google_media_item_id=str(media_item["id"]),
                                google_product_url=media_item.get("productUrl"),
                                album_id=album_id,
                                in_album=bool(album_id),
                                is_favorite=True,
                            )
                            uploaded_count += 1
                            log(
                                f"[{favorites_found}] Synced '{item.filename}' -> Google item {media_item['id']}"
                            )

                except ICloudAuthError:
                    raise
                except GooglePhotosAPIError as exc:
                    if exc.status_code in (401, 403):
                        raise
                    error_count += 1
                    self.db.record_sync_error(run_id, item.asset_key, item.filename, str(exc))
                    log(f"ERROR syncing '{item.filename}': {exc}")
                except Exception as exc:
                    error_count += 1
                    self.db.record_sync_error(run_id, item.asset_key, item.filename, str(exc))
                    log(f"ERROR syncing '{item.filename}': {exc}")

            if cancel_event is not None and cancel_event.is_set() and not stopped_by_user:
                partial_scan = True
                stopped_by_user = True
                log("Sync stopped by user request during scan. Progress so far has been saved.")

            if limit is not None and favorites_found >= limit:
                partial_scan = True

            # Handle items unfavorited on iPhone ONLY if the full Favorites scan completed.
            if not partial_scan:
                unfavorited = self.db.get_favorites_not_in(seen_asset_keys)
                if unfavorited:
                    if dry_run:
                        for row in unfavorited:
                            if (
                                settings.remove_unfavorited_from_album
                                and effective_album_name
                                and row["in_album"] == 1
                            ):
                                removed_from_album_count += 1
                                log(
                                    f"[DRY RUN] Would remove unfavorited '{row['filename']}' from album '{effective_album_name}'."
                                )
                            else:
                                log(
                                    f"[DRY RUN] Would mark '{row['filename']}' as unfavorited."
                                )
                    else:
                        to_remove_ids: list[str] = []
                        removed_icloud_ids: set[str] = set()
                        unfavorited_set = {row["icloud_id"] for row in unfavorited}

                        if settings.remove_unfavorited_from_album and album_id is not None:
                            for row in unfavorited:
                                if row["in_album"] == 1 and row["album_id"] == album_id:
                                    g_id = row["google_media_item_id"]
                                    if not self.db.has_active_favorite_with_google_id(
                                        g_id,
                                        album_id=album_id,
                                        excluding_icloud_ids=unfavorited_set,
                                    ):
                                        if g_id not in to_remove_ids:
                                            to_remove_ids.append(g_id)
                                        removed_icloud_ids.add(row["icloud_id"])

                            if to_remove_ids:
                                assert gphotos is not None
                                gphotos.remove_from_album(album_id, to_remove_ids)
                                removed_from_album_count = len(to_remove_ids)
                                log(
                                    f"Removed {removed_from_album_count} unfavorited item(s) from album '{effective_album_name}'."
                                )

                        for row in unfavorited:
                            self.db.mark_unfavorited(
                                row["icloud_id"],
                                removed_from_album=(row["icloud_id"] in removed_icloud_ids),
                            )

            # Sync additional user-selected iCloud albums into matching Google Photos albums.
            if (
                settings.selected_icloud_albums
                and not stopped_by_user
                and (limit is None or favorites_found < limit)
            ):
                for sel_album_id in settings.selected_icloud_albums:
                    if cancel_event is not None and cancel_event.is_set():
                        stopped_by_user = True
                        log("Sync stopped by user request. Progress so far has been saved.")
                        break
                    if limit is not None and favorites_found >= limit:
                        break

                    album_obj = album_map.get(sel_album_id)
                    if album_obj is None:
                        log(
                            f"Selected iCloud album '{sel_album_id}' was not found on iCloud; skipping."
                        )
                        continue

                    target_album_name = (
                        str(getattr(album_obj, "name", None) or str(album_obj)).strip()
                        or sel_album_id
                    )
                    target_google_album_id: str | None = None
                    cache_key = f"album_id:{target_album_name}"
                    if not dry_run:
                        assert gphotos is not None
                        cached_id = self.db.get_setting(cache_key)
                        target_google_album_id = gphotos.ensure_album(
                            target_album_name,
                            cached_album_id=cached_id,
                        )
                        self.db.set_setting(cache_key, target_google_album_id)
                        log(
                            f"Syncing iCloud album '{target_album_name}' -> Google album ({target_google_album_id})..."
                        )
                    else:
                        target_google_album_id = self.db.get_setting(cache_key)
                        log(f"[DRY RUN] Scanning iCloud album '{target_album_name}'...")

                    seen_album_keys: set[str] = set()
                    album_partial = False

                    for item in iter_album_items(
                        album_obj,
                        include_live_photo_videos=settings.include_live_photo_videos,
                    ):
                        if cancel_event is not None and cancel_event.is_set():
                            album_partial = True
                            stopped_by_user = True
                            log("Sync stopped by user request. Progress so far has been saved.")
                            break
                        if limit is not None and favorites_found >= limit:
                            album_partial = True
                            log(
                                f"Reached item limit ({limit}); stopping album scan early."
                            )
                            break

                        seen_album_keys.add(item.asset_key)
                        favorites_found += 1
                        report_progress(
                            favorites_found,
                            estimated_total,
                            f"[{target_album_name}] {item.filename}",
                        )

                        try:
                            membership = self.db.get_album_membership(
                                sel_album_id, item.asset_key
                            )
                            if membership is not None and (
                                target_google_album_id is None
                                or membership["google_album_id"] == target_google_album_id
                            ):
                                if not dry_run:
                                    self.db.touch_album_membership(
                                        sel_album_id,
                                        item.asset_key,
                                        icloud_album_name=target_album_name,
                                    )
                                skipped_count += 1
                                continue

                            existing = self.db.get_asset(item.asset_key)
                            needs_upload = existing is None

                            if existing is not None:
                                if dry_run:
                                    readded_count += 1
                                    log(
                                        f"[DRY RUN] Would add existing '{item.filename}' to album '{target_album_name}'."
                                    )
                                    continue
                                assert gphotos is not None and target_google_album_id is not None
                                try:
                                    gphotos.add_to_album(
                                        target_google_album_id,
                                        [existing["google_media_item_id"]],
                                    )
                                    self.db.upsert_album_membership(
                                        icloud_album_id=sel_album_id,
                                        asset_key=item.asset_key,
                                        icloud_album_name=target_album_name,
                                        google_album_id=target_google_album_id,
                                        google_media_item_id=existing["google_media_item_id"],
                                    )
                                    readded_count += 1
                                    log(
                                        f"Added existing '{item.filename}' to album '{target_album_name}'."
                                    )
                                except GooglePhotosAPIError as exc:
                                    if exc.status_code in (400, 404):
                                        log(
                                            f"Existing Google Photos item for '{item.filename}' was deleted remotely; re-uploading."
                                        )
                                        needs_upload = True
                                    else:
                                        raise

                            if needs_upload:
                                if dry_run:
                                    uploaded_count += 1
                                    log(
                                        f"[DRY RUN] Would upload '{item.filename}' to album '{target_album_name}'."
                                    )
                                    continue

                                assert gphotos is not None and target_google_album_id is not None
                                log(
                                    f"[{favorites_found}] Downloading '{item.filename}' for album '{target_album_name}' ({item.version_key})..."
                                )
                                data = download_favorite_bytes(item)
                                sha256 = hashlib.sha256(data).hexdigest()

                                dup = self.db.get_asset_by_sha256(sha256)
                                reused = False
                                preserve_fav = bool(existing["is_favorite"]) if existing else False
                                preserve_in_fav_album = (
                                    bool(existing["in_album"]) if existing else False
                                )
                                preserve_fav_album_id = (
                                    existing["album_id"] if existing else None
                                )

                                if dup is not None:
                                    try:
                                        gphotos.add_to_album(
                                            target_google_album_id,
                                            [dup["google_media_item_id"]],
                                        )
                                        self.db.upsert_asset(
                                            icloud_id=item.asset_key,
                                            filename=item.filename,
                                            item_type=item.item_type,
                                            asset_date=item.asset_date,
                                            size_bytes=(
                                                item.size_bytes
                                                if item.size_bytes is not None
                                                else len(data)
                                            ),
                                            sha256=sha256,
                                            google_media_item_id=dup["google_media_item_id"],
                                            google_product_url=dup.get("google_product_url"),
                                            album_id=preserve_fav_album_id,
                                            in_album=preserve_in_fav_album,
                                            is_favorite=preserve_fav,
                                        )
                                        self.db.upsert_album_membership(
                                            icloud_album_id=sel_album_id,
                                            asset_key=item.asset_key,
                                            icloud_album_name=target_album_name,
                                            google_album_id=target_google_album_id,
                                            google_media_item_id=dup["google_media_item_id"],
                                        )
                                        readded_count += 1
                                        reused = True
                                        log(
                                            f"Deduplicated '{item.filename}' into album '{target_album_name}'."
                                        )
                                    except GooglePhotosAPIError as exc:
                                        if exc.status_code not in (400, 404):
                                            raise

                                if not reused:
                                    log(
                                        f"Uploading '{item.filename}' ({len(data)} bytes) to album '{target_album_name}'..."
                                    )
                                    upload_token = gphotos.upload_bytes(data, item.filename)
                                    media_item = gphotos.create_media_item(
                                        upload_token,
                                        item.filename,
                                        album_id=target_google_album_id,
                                    )
                                    g_item_id = str(media_item["id"])
                                    self.db.upsert_asset(
                                        icloud_id=item.asset_key,
                                        filename=item.filename,
                                        item_type=item.item_type,
                                        asset_date=item.asset_date,
                                        size_bytes=(
                                            item.size_bytes
                                            if item.size_bytes is not None
                                            else len(data)
                                        ),
                                        sha256=sha256,
                                        google_media_item_id=g_item_id,
                                        google_product_url=media_item.get("productUrl"),
                                        album_id=preserve_fav_album_id,
                                        in_album=preserve_in_fav_album,
                                        is_favorite=preserve_fav,
                                    )
                                    self.db.upsert_album_membership(
                                        icloud_album_id=sel_album_id,
                                        asset_key=item.asset_key,
                                        icloud_album_name=target_album_name,
                                        google_album_id=target_google_album_id,
                                        google_media_item_id=g_item_id,
                                    )
                                    uploaded_count += 1
                                    log(
                                        f"[{favorites_found}] Synced '{item.filename}' to '{target_album_name}' -> Google item {g_item_id}"
                                    )

                        except ICloudAuthError:
                            raise
                        except GooglePhotosAPIError as exc:
                            if exc.status_code in (401, 403):
                                raise
                            error_count += 1
                            self.db.record_sync_error(
                                run_id, item.asset_key, item.filename, str(exc)
                            )
                            log(
                                f"ERROR syncing '{item.filename}' for album '{target_album_name}': {exc}"
                            )
                        except Exception as exc:
                            error_count += 1
                            self.db.record_sync_error(
                                run_id, item.asset_key, item.filename, str(exc)
                            )
                            log(
                                f"ERROR syncing '{item.filename}' for album '{target_album_name}': {exc}"
                            )

                    if (
                        not album_partial
                        and not stopped_by_user
                        and settings.remove_unfavorited_from_album
                    ):
                        removed_members = self.db.get_album_memberships_not_in(
                            sel_album_id, seen_album_keys
                        )
                        if removed_members:
                            if dry_run:
                                removed_from_album_count += len(removed_members)
                                for row in removed_members:
                                    log(
                                        f"[DRY RUN] Would remove '{row['asset_key']}' from album '{target_album_name}'."
                                    )
                            elif target_google_album_id is not None:
                                assert gphotos is not None
                                removed_keys = {r["asset_key"] for r in removed_members}
                                gids_to_remove: list[str] = []
                                for row in removed_members:
                                    if row["google_album_id"] == target_google_album_id:
                                        gid = row["google_media_item_id"]
                                        if not self.db.has_active_membership_with_google_id(
                                            sel_album_id,
                                            gid,
                                            google_album_id=target_google_album_id,
                                            excluding_asset_keys=removed_keys,
                                        ):
                                            if gid not in gids_to_remove:
                                                gids_to_remove.append(gid)
                                if gids_to_remove:
                                    gphotos.remove_from_album(
                                        target_google_album_id, gids_to_remove
                                    )
                                    removed_from_album_count += len(gids_to_remove)
                                    log(
                                        f"Removed {len(gids_to_remove)} item(s) no longer in iCloud album '{target_album_name}'."
                                    )
                                for row in removed_members:
                                    self.db.delete_album_membership(
                                        sel_album_id, row["asset_key"]
                                    )

            final_status = "dry_run" if dry_run else ("stopped" if stopped_by_user else "succeeded")
            if (
                not dry_run
                and not stopped_by_user
                and error_count > 0
                and uploaded_count == 0
                and readded_count == 0
                and skipped_count == 0
            ):
                final_status = "failed"

            prefix = "[DRY RUN] " if dry_run else ("[STOPPED] " if stopped_by_user else "")
            summary = (
                f"{prefix}"
                f"Scanned {favorites_found} favorite(s): "
                f"{uploaded_count} uploaded, {readded_count} re-added to album, "
                f"{skipped_count} already synced, {removed_from_album_count} removed from album, "
                f"{error_count} error(s)."
            )
            log(summary)
            report_progress(
                favorites_found,
                estimated_total if estimated_total is not None else favorites_found,
                "",
            )

            return self.db.finish_run(
                run_id,
                status=final_status,
                favorites_found=favorites_found,
                uploaded_count=uploaded_count,
                readded_count=readded_count,
                skipped_count=skipped_count,
                removed_from_album_count=removed_from_album_count,
                error_count=error_count,
                summary=summary,
            )

        except Exception as exc:
            err_msg = f"Sync aborted: {exc}"
            log(err_msg)
            self.db.finish_run(
                run_id,
                status="failed",
                favorites_found=favorites_found,
                uploaded_count=uploaded_count,
                readded_count=readded_count,
                skipped_count=skipped_count,
                removed_from_album_count=removed_from_album_count,
                error_count=error_count + 1,
                summary=err_msg,
            )
            raise
        finally:
            if opened_icloud is not None:
                try:
                    opened_icloud.session.close()
                except Exception:
                    pass
            ICLOUD_LOCK.release()
