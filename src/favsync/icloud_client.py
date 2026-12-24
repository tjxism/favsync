"""iCloud Photos authentication, session management, and Favorites reader."""

from __future__ import annotations

import shutil
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pyicloud import PyiCloudService
from pyicloud.common.cloudkit import CKZoneIDReq
from pyicloud.exceptions import (
    PyiCloud2FARequiredException,
    PyiCloud2SARequiredException,
    PyiCloudAcceptTermsException,
    PyiCloudAccountLockedException,
    PyiCloudAuthRequiredException,
    PyiCloudException,
    PyiCloudFailedLoginException,
    PyiCloudNoStoredPasswordAvailableException,
    PyiCloudServiceNotActivatedException,
    PyiCloudTrustedDeviceChallengeRequiredException,
)
from pyicloud.services.photos import (
    PhotosApiError,
    PhotosAuthError,
    PhotosServiceException,
    PhotosZoneNotFoundError,
)
from pyicloud.services.photos.constants import (
    DirectionEnum,
    ListTypeEnum,
    ObjectTypeEnum,
    SmartAlbumEnum,
)
from pyicloud.services.photos.mappers import record_field_value
from pyicloud.services.photos.queries import list_query
from pyicloud.services.photos.service import (
    PHOTO_DESIRED_KEYS,
    PRIMARY_ZONE,
    PhotoAlbum,
    PhotoAlbumFolder,
    PhotoAsset,
    PhotoLibrary,
    _can_use_typed_cloudkit,
    _is_shared_library_zone_name,
)

from favsync.config import SecretStore, get_icloud_cookie_dir

# pyicloud cookie/session storage is single-writer; serialize all iCloud operations.
ICLOUD_LOCK = threading.RLock()

# Google Photos REST API rejects image uploads larger than 200 MiB (HTTP 413).
GOOGLE_PHOTOS_MAX_IMAGE_BYTES = 200 * 1024 * 1024
_EXTRA_IMAGE_EXTENSIONS = (".jxl", ".avif", ".tif", ".tiff", ".bmp")
_EXTRA_IMAGE_UTIS = ("public.jpeg-xl", "public.avif", "public.tiff", "com.microsoft.bmp")
_IMAGE_FALLBACK_VERSIONS = ("alternative", "medium", "medium_image", "thumb", "thumb_image")

# CloudKit /records/query caps returned records at 200 (100 CPLAsset + 100 CPLMaster).
_CLOUDKIT_PAGE_STEP = 90
_CLOUDKIT_RESULTS_LIMIT = 200
_CLOUDKIT_LOOKUP_CHUNK = 100
_CLOUDKIT_SCAN_WORKERS = 8

# Minimal fields required to scan all assets and filter Favorites without downloading URL tokens.
_SCAN_DESIRED_KEYS = [
    "recordName",
    "recordType",
    "masterRef",
    "assetDate",
    "addedDate",
    "isFavorite",
    "isHidden",
    "isDeleted",
    "isExpunged",
    "assetSubtype",
    "assetSubtypeV2",
    "vidComplVisibilityState",
    "filenameEnc",
    "itemType",
    "resOriginalFileType",
    "resOriginalVidComplFileType",
]


class ICloudAuthError(Exception):
    """Raised when iCloud authentication or session verification fails."""


class ICloudReauthRequiredError(ICloudAuthError):
    """Raised when stored iCloud credentials/session require interactive 2FA/login."""


class ICloudTermsNotAcceptedError(ICloudAuthError):
    """Raised when Apple requires accepting updated Terms of Service."""


@dataclass
class FavoriteItem:
    """Normalized representation of a favorited iCloud photo/video (or Live Photo video)."""

    asset_key: str
    icloud_id: str
    filename: str
    item_type: str
    size_bytes: int | None
    asset_date: str | None
    version_key: str
    raw_asset: Any


def _format_photos_error(exc: Exception) -> str:
    msg = str(exc)
    lower = msg.lower()
    if "icloud-content.com" in lower and ("410" in lower or "403" in lower or "expired" in lower):
        return (
            "iCloud asset download link expired while transferring (HTTP 410/403 from icloud-content.com). "
            "A fresh link will be fetched on the next sync."
        )
    if (
        isinstance(exc, PhotosAuthError)
        or "access_denied" in lower
        or "private db" in lower
        or "403" in lower
    ):
        return (
            f"iCloud Photos denied access ({msg}). If you use Apple's Advanced Data "
            "Protection, enable 'Access iCloud Data on the Web' on your iPhone under "
            "Settings > [Your Name] > iCloud, then re-authenticate."
        )
    if isinstance(exc, PhotosZoneNotFoundError):
        return f"iCloud Photos library zone was not found ({msg}). Ensure iCloud Photos is enabled on your Apple Account."
    return f"iCloud Photos error: {msg}"


class ICloudAuthManager:
    """Manages interactive iCloud login, 2FA/2SA challenges, and saved sessions."""

    def __init__(self) -> None:
        self._state_lock = threading.RLock()
        self._pending_service: PyiCloudService | None = None
        self._pending_meta: dict[str, Any] = {}
        self._runtime_password: str | None = None
        self._reauth_required: bool = False
        self._auth_error: str | None = None

    def _set_auth_state(self, reauth_required: bool, auth_error: str | None) -> None:
        with self._state_lock:
            self._reauth_required = bool(reauth_required)
            self._auth_error = auth_error

    def _close_pending(self) -> None:
        with self._state_lock:
            pending = self._pending_service
            self._pending_service = None
            self._pending_meta = {}
        if pending is not None:
            try:
                pending.session.close()
            except Exception:
                pass

    def reauth_required(self) -> bool:
        """Return True when the active or stored iCloud session requires re-auth/2FA."""
        with self._state_lock:
            return self._reauth_required

    def auth_error(self) -> str | None:
        """Return any human-readable iCloud authentication error message."""
        with self._state_lock:
            return self._auth_error

    def pending_state(self) -> str | None:
        """Return '2fa_required' or '2sa_required' if a challenge is awaiting a code."""
        with self._state_lock:
            if self._pending_service is None:
                return None
            return self._pending_meta.get("challenge_type")

    def pending_devices(self) -> list[dict[str, Any]]:
        """Return trusted device labels if a 2SA challenge is pending."""
        with self._state_lock:
            if self._pending_service is None:
                return []
            return list(self._pending_meta.get("devices", []))

    def get_runtime_password(self) -> str | None:
        """Return any session-only password held in memory."""
        with self._state_lock:
            return self._runtime_password

    def _persist_authenticated_state(
        self,
        secret_store: SecretStore,
        *,
        apple_id: str,
        password: str,
        china_mainland: bool,
        accept_terms: bool,
        save_password: bool,
    ) -> None:
        with self._state_lock:
            self._runtime_password = password
            self._reauth_required = False
            self._auth_error = None
        updates: dict[str, Any] = {
            "icloud_apple_id": apple_id.strip().lower(),
            "icloud_china_mainland": bool(china_mainland),
            "icloud_accept_terms": bool(accept_terms),
        }
        if save_password:
            updates["icloud_password"] = password
            secret_store.update(**updates)
        else:
            secret_store.update(**updates)
            secret_store.delete("icloud_password")

    def _capture_challenge(
        self,
        api: PyiCloudService,
        *,
        apple_id: str,
        password: str,
        china_mainland: bool,
        accept_terms: bool,
        save_password: bool,
        auth_error: str | None = None,
    ) -> dict[str, Any]:
        """Store a pending 2FA/2SA PyiCloudService challenge and return challenge metadata."""
        if getattr(api, "requires_2fa", False):
            if getattr(api, "security_key_names", None):
                try:
                    api.session.close()
                except Exception:
                    pass
                msg = (
                    "Hardware security keys (FIDO2) are required for this account "
                    "and are not supported by the headless web login flow."
                )
                self._set_auth_state(True, msg)
                return {"status": "security_key_unsupported", "message": msg}
            try:
                api.request_2fa_code()
            except PyiCloudException as exc:
                try:
                    api.session.close()
                except Exception:
                    pass
                msg = f"Failed to request 2FA code: {exc}"
                self._set_auth_state(True, msg)
                raise ICloudAuthError(msg) from exc

            with self._state_lock:
                self._pending_service = api
                self._pending_meta = {
                    "challenge_type": "2fa_required",
                    "apple_id": apple_id,
                    "password": password,
                    "china_mainland": china_mainland,
                    "accept_terms": accept_terms,
                    "save_password": save_password,
                }
                self._reauth_required = True
                self._auth_error = auth_error
            return {
                "status": "2fa_required",
                "message": "Enter the 6-digit verification code sent to your trusted Apple device or phone.",
            }

        devices = [
            {
                "index": idx,
                "label": dev.get("deviceName")
                or f"SMS to {dev.get('phoneNumber', 'trusted number')}",
            }
            for idx, dev in enumerate(getattr(api, "trusted_devices", None) or [])
        ]
        with self._state_lock:
            self._pending_service = api
            self._pending_meta = {
                "challenge_type": "2sa_required",
                "apple_id": apple_id,
                "password": password,
                "china_mainland": china_mainland,
                "accept_terms": accept_terms,
                "save_password": save_password,
                "devices": devices,
            }
            self._reauth_required = True
            self._auth_error = auth_error
        return {
            "status": "2sa_required",
            "devices": devices,
            "message": "Two-step authentication required. Select a device to receive a code.",
        }

    def start_login(
        self,
        secret_store: SecretStore,
        *,
        apple_id: str,
        password: str,
        cookie_dir: Path | None = None,
        china_mainland: bool = False,
        accept_terms: bool = False,
        save_password: bool = True,
    ) -> dict[str, Any]:
        """Begin iCloud authentication; handles direct login or triggers 2FA/2SA."""
        apple_id_clean = apple_id.strip().lower()
        if not apple_id_clean or not password:
            raise ICloudAuthError("Apple ID and password are required.")

        resolved_cookie_dir = cookie_dir or get_icloud_cookie_dir(secret_store.data_dir)
        with ICLOUD_LOCK:
            self._close_pending()
            try:
                api = PyiCloudService(
                    apple_id_clean,
                    password,
                    cookie_directory=str(resolved_cookie_dir),
                    china_mainland=china_mainland,
                    accept_terms=accept_terms,
                    refresh_interval=None,
                    with_family=False,
                )
            except PyiCloudAcceptTermsException as exc:
                msg = (
                    "Apple requires accepting updated Terms of Service. "
                    "Enable 'Accept updated iCloud Terms of Service' (--accept-terms) and retry."
                )
                self._set_auth_state(True, msg)
                raise ICloudTermsNotAcceptedError(msg) from exc
            except PyiCloudAccountLockedException as exc:
                msg = "This Apple Account is locked. Unlock it at iforgot.apple.com before retrying."
                self._set_auth_state(True, msg)
                raise ICloudAuthError(msg) from exc
            except PyiCloudFailedLoginException as exc:
                msg = f"iCloud sign-in failed: {exc}. Check your Apple ID and password."
                self._set_auth_state(True, msg)
                raise ICloudAuthError(msg) from exc
            except PyiCloudException as exc:
                msg = f"iCloud authentication failed: {exc}"
                self._set_auth_state(True, msg)
                raise ICloudAuthError(msg) from exc

            if api.requires_2fa or api.requires_2sa:
                return self._capture_challenge(
                    api,
                    apple_id=apple_id_clean,
                    password=password,
                    china_mainland=china_mainland,
                    accept_terms=accept_terms,
                    save_password=save_password,
                )

            try:
                if not api.is_trusted_session:
                    api.trust_session()
            except PyiCloudException as exc:
                try:
                    api.session.close()
                except Exception:
                    pass
                msg = f"Failed to trust iCloud session: {exc}"
                self._set_auth_state(True, msg)
                raise ICloudAuthError(msg) from exc

            self._persist_authenticated_state(
                secret_store,
                apple_id=apple_id_clean,
                password=password,
                china_mainland=china_mainland,
                accept_terms=accept_terms,
                save_password=save_password,
            )
            try:
                api.session.close()
            except Exception:
                pass
            return {
                "status": "authenticated",
                "apple_id": apple_id_clean,
                "message": "Connected to iCloud.",
            }

    def request_2fa_renewal(
        self,
        secret_store: SecretStore,
        *,
        cookie_dir: Path | None = None,
        accept_terms: bool | None = None,
    ) -> dict[str, Any]:
        """Trigger a fresh iCloud login / 2FA code using credentials already stored on the NAS."""
        secrets = secret_store.load()
        apple_id = secrets.get("icloud_apple_id")
        password = secrets.get("icloud_password") or self.get_runtime_password()
        if not apple_id or not password:
            msg = "No saved iCloud password on NAS. Sign in with your Apple ID and password."
            self._set_auth_state(True, msg)
            raise ICloudReauthRequiredError(msg)
        effective_terms = (
            bool(secrets.get("icloud_accept_terms", False))
            if accept_terms is None
            else bool(accept_terms)
        )
        return self.start_login(
            secret_store,
            apple_id=apple_id,
            password=password,
            cookie_dir=cookie_dir,
            china_mainland=bool(secrets.get("icloud_china_mainland", False)),
            accept_terms=effective_terms,
            save_password=bool(secrets.get("icloud_password")),
        )

    def verify_2fa(self, secret_store: SecretStore, code: str) -> dict[str, Any]:
        """Complete a pending 2FA challenge using the exact pending PyiCloudService."""
        cleaned = code.strip().replace(" ", "")
        if not cleaned:
            raise ICloudAuthError("Verification code cannot be empty.")

        with ICLOUD_LOCK:
            api = self._pending_service
            meta = dict(self._pending_meta)
            if api is None or meta.get("challenge_type") != "2fa_required":
                raise ICloudReauthRequiredError(
                    "No active 2FA session found. Please sign in with your Apple ID and password first."
                )
            try:
                ok = api.validate_2fa_code(cleaned)
            except PyiCloudTrustedDeviceChallengeRequiredException:
                try:
                    api.request_2fa_code()
                except PyiCloudException:
                    pass
                return {
                    "status": "2fa_required",
                    "ok": False,
                    "message": (
                        "Verification code expired or was rejected; a new code was requested. "
                        "Please enter the latest 6-digit code."
                    ),
                }
            except PyiCloudException as exc:
                raise ICloudAuthError(f"2FA verification failed: {exc}") from exc

            if not ok:
                return {
                    "status": "2fa_required",
                    "ok": False,
                    "message": "Invalid verification code. Please check the code and try again.",
                }

            try:
                if not api.is_trusted_session:
                    api.trust_session()
            except PyiCloudException as exc:
                raise ICloudAuthError(f"2FA succeeded, but trusting session failed: {exc}") from exc

            self._persist_authenticated_state(
                secret_store,
                apple_id=meta["apple_id"],
                password=meta["password"],
                china_mainland=meta["china_mainland"],
                accept_terms=meta["accept_terms"],
                save_password=meta["save_password"],
            )
            self._close_pending()
            return {
                "status": "authenticated",
                "ok": True,
                "apple_id": meta["apple_id"],
                "message": "iCloud 2FA verified and session trusted.",
            }

    def send_2sa_code(self, device_index: int = 0) -> dict[str, Any]:
        """Send a 2SA code to a trusted device for an active 2SA challenge."""
        with ICLOUD_LOCK:
            api = self._pending_service
            meta = dict(self._pending_meta)
            if api is None or meta.get("challenge_type") != "2sa_required":
                raise ICloudReauthRequiredError("No active 2SA session found.")
            devices = api.trusted_devices or []
            if device_index < 0 or device_index >= len(devices):
                raise ICloudAuthError("Invalid trusted device index.")
            if not api.send_verification_code(devices[device_index]):
                raise ICloudAuthError("Apple rejected sending the 2SA verification code.")
            return {"status": "2sa_code_sent", "device_index": device_index}

    def verify_2sa(
        self,
        secret_store: SecretStore,
        code: str,
        device_index: int = 0,
    ) -> dict[str, Any]:
        """Complete a pending 2SA challenge."""
        cleaned = code.strip()
        if not cleaned:
            raise ICloudAuthError("Verification code cannot be empty.")

        with ICLOUD_LOCK:
            api = self._pending_service
            meta = dict(self._pending_meta)
            if api is None or meta.get("challenge_type") != "2sa_required":
                raise ICloudReauthRequiredError("No active 2SA session found.")
            devices = api.trusted_devices or []
            if device_index < 0 or device_index >= len(devices):
                raise ICloudAuthError("Invalid trusted device index.")
            if not api.validate_verification_code(devices[device_index], cleaned):
                return {
                    "status": "2sa_required",
                    "ok": False,
                    "message": "Invalid 2SA verification code.",
                }
            self._persist_authenticated_state(
                secret_store,
                apple_id=meta["apple_id"],
                password=meta["password"],
                china_mainland=meta["china_mainland"],
                accept_terms=meta["accept_terms"],
                save_password=meta["save_password"],
            )
            self._close_pending()
            return {
                "status": "authenticated",
                "ok": True,
                "apple_id": meta["apple_id"],
                "message": "iCloud 2SA verified.",
            }

    def open_authenticated_service(
        self,
        secret_store: SecretStore,
        cookie_dir: Path | None = None,
        runtime_password: str | None = None,
    ) -> PyiCloudService:
        """Open a PyiCloudService from stored session/credentials, raising if re-auth is needed."""
        resolved_cookie_dir = cookie_dir or get_icloud_cookie_dir(secret_store.data_dir)
        with ICLOUD_LOCK:
            secrets = secret_store.load()
            apple_id = secrets.get("icloud_apple_id")
            if not apple_id:
                raise ICloudReauthRequiredError("iCloud is not connected yet.")
            password = (
                runtime_password
                if runtime_password is not None
                else (secrets.get("icloud_password") or self.get_runtime_password())
            )
            if not password:
                raise ICloudReauthRequiredError(
                    "iCloud password was not saved and is no longer in memory. Please sign in again."
                )
            china_mainland = bool(secrets.get("icloud_china_mainland", False))
            accept_terms = bool(secrets.get("icloud_accept_terms", False))

            try:
                api = PyiCloudService(
                    apple_id,
                    password,
                    cookie_directory=str(resolved_cookie_dir),
                    china_mainland=china_mainland,
                    accept_terms=accept_terms,
                    refresh_interval=None,
                    with_family=False,
                )
            except (
                PyiCloud2FARequiredException,
                PyiCloud2SARequiredException,
                PyiCloudAuthRequiredException,
                PyiCloudNoStoredPasswordAvailableException,
                PyiCloudFailedLoginException,
            ) as exc:
                self._set_auth_state(
                    True,
                    "iCloud session expired or credentials changed. Verify 2FA or sign in again.",
                )
                raise ICloudReauthRequiredError(
                    "iCloud session expired and requires 2FA or sign-in."
                ) from exc
            except PyiCloudAcceptTermsException as exc:
                self._set_auth_state(
                    True,
                    "Apple requires accepting updated iCloud Terms of Service.",
                )
                raise ICloudTermsNotAcceptedError(
                    "Apple requires accepting updated Terms of Service (--accept-terms)."
                ) from exc
            except PyiCloudException as exc:
                self._set_auth_state(True, f"Failed to connect to iCloud: {exc}")
                raise ICloudAuthError(f"Failed to connect to iCloud: {exc}") from exc

            if api.requires_2fa or api.requires_2sa:
                self._close_pending()
                save_pw_flag = bool(secrets.get("icloud_password"))
                err_note = (
                    "iCloud session expired — enter the 6-digit Apple 2FA code or request a new code."
                    if api.requires_2fa
                    else "iCloud session expired and requires two-step (2SA) verification."
                )
                try:
                    challenge = self._capture_challenge(
                        api,
                        apple_id=apple_id,
                        password=password,
                        china_mainland=china_mainland,
                        accept_terms=accept_terms,
                        save_password=save_pw_flag,
                        auth_error=err_note,
                    )
                except ICloudAuthError as exc:
                    raise ICloudReauthRequiredError(
                        f"iCloud session expired ({exc}). Request a new 2FA code or sign in again."
                    ) from exc
                if challenge.get("status") == "security_key_unsupported":
                    raise ICloudReauthRequiredError(str(challenge.get("message")))
                raise ICloudReauthRequiredError(
                    "iCloud session requires two-factor authentication. Enter the code in the app."
                )

            self._set_auth_state(False, None)
            return api

    def logout(self, secret_store: SecretStore, cookie_dir: Path | None = None) -> None:
        """Clear stored iCloud credentials, memory password, and cached cookie session."""
        resolved_cookie_dir = cookie_dir or get_icloud_cookie_dir(secret_store.data_dir)
        with ICLOUD_LOCK:
            self._close_pending()
            with self._state_lock:
                self._runtime_password = None
                self._reauth_required = False
                self._auth_error = None
            secret_store.delete(
                "icloud_apple_id",
                "icloud_password",
                "icloud_china_mainland",
                "icloud_accept_terms",
            )
            if resolved_cookie_dir.exists():
                for child in resolved_cookie_dir.iterdir():
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)


def _classify_item_type(photo: Any) -> str:
    """Normalize iCloud item type so next-gen stills like .jxl count as images."""
    raw_item_type = str(getattr(photo, "item_type", "image") or "image")
    if raw_item_type != "movie":
        return raw_item_type

    filename_lower = (getattr(photo, "filename", None) or "").lower()
    if filename_lower.endswith(_EXTRA_IMAGE_EXTENSIONS):
        return "image"

    master_rec = getattr(photo, "_master_record", None)
    if master_rec is not None:
        for field_name in ("itemType", "resOriginalFileType"):
            uti = record_field_value(master_rec, field_name)
            if isinstance(uti, str) and (
                uti in _EXTRA_IMAGE_UTIS or uti.startswith("image/")
            ):
                return "image"

    versions = getattr(photo, "versions", None) or {}
    orig_type = str((versions.get("original") or {}).get("type") or "")
    if orig_type in _EXTRA_IMAGE_UTIS or orig_type.startswith("image/"):
        return "image"

    return raw_item_type


def _select_version_and_meta(
    photo: Any,
    *,
    photo_id: str,
    item_type: str,
) -> tuple[str, str, int | None]:
    """Select download version, filename, and size, falling back if image > 200 MiB."""
    versions = getattr(photo, "versions", None) or {}
    if "original" in versions:
        version_key = "original"
    elif "medium" in versions:
        version_key = "medium"
    else:
        version_key = "original"

    version_meta = versions.get(version_key, {})
    size_val = version_meta.get("size")
    if size_val is None and version_key == "original":
        size_val = getattr(photo, "size", None)

    if (
        item_type == "image"
        and size_val is not None
        and int(size_val) > GOOGLE_PHOTOS_MAX_IMAGE_BYTES
    ):
        for fallback_key in _IMAGE_FALLBACK_VERSIONS:
            cand = versions.get(fallback_key)
            if not cand:
                continue
            cand_size = cand.get("size")
            if cand_size is None or int(cand_size) <= GOOGLE_PHOTOS_MAX_IMAGE_BYTES:
                version_key = fallback_key
                version_meta = cand
                size_val = cand_size
                break

    filename = version_meta.get("filename") or getattr(photo, "filename", None) or f"{photo_id}.bin"
    if (
        version_key != "original"
        and not version_meta.get("filename")
        and str(version_meta.get("type") or "") == "public.jpeg"
    ):
        filename = f"{Path(filename).stem}.JPG"

    size_bytes = int(size_val) if size_val is not None else None
    return version_key, filename, size_bytes


def _photo_to_favorite_items(
    photo: Any,
    *,
    include_live_photo_videos: bool,
) -> list[FavoriteItem]:
    """Convert one iCloud PhotoAsset into FavoriteItem(s), including optional Live video."""
    photo_id = getattr(photo, "id", None)
    if not photo_id:
        return []

    item_type = _classify_item_type(photo)
    version_key, filename, size_bytes = _select_version_and_meta(
        photo,
        photo_id=photo_id,
        item_type=item_type,
    )
    asset_date_obj = getattr(photo, "asset_date", None)
    asset_date = asset_date_obj.isoformat() if asset_date_obj else None

    items = [
        FavoriteItem(
            asset_key=photo_id,
            icloud_id=photo_id,
            filename=filename,
            item_type=item_type,
            size_bytes=size_bytes,
            asset_date=asset_date,
            version_key=version_key,
            raw_asset=photo,
        )
    ]

    versions = getattr(photo, "versions", None) or {}
    master_rec = getattr(photo, "_master_record", None)
    has_live_video = "original_video" in versions or (
        master_rec is not None
        and record_field_value(master_rec, "resOriginalVidComplFileType") is not None
    )
    if (
        include_live_photo_videos
        and getattr(photo, "is_live_photo", False)
        and has_live_video
    ):
        vid_meta = versions.get("original_video") or {}
        vid_filename = vid_meta.get("filename") or f"{Path(filename).stem}.MOV"
        vid_size = vid_meta.get("size")
        items.append(
            FavoriteItem(
                asset_key=f"{photo_id}:live_video",
                icloud_id=photo_id,
                filename=vid_filename,
                item_type="movie",
                size_bytes=int(vid_size) if vid_size is not None else None,
                asset_date=asset_date,
                version_key="original_video",
                raw_asset=photo,
            )
        )

    return items


def _iter_album_favorites(
    album: Any,
    *,
    seen_photo_ids: set[str],
    include_live_photo_videos: bool,
) -> Iterator[FavoriteItem]:
    for photo in album:
        photo_id = getattr(photo, "id", None)
        if not photo_id or photo_id in seen_photo_ids:
            continue
        seen_photo_ids.add(photo_id)
        yield from _photo_to_favorite_items(
            photo,
            include_live_photo_videos=include_live_photo_videos,
        )


def _build_unindexed_root_library(photos_service: Any) -> Any:
    """Build the private root PhotoLibrary without requiring CheckIndexingState=FINISHED."""
    session = getattr(photos_service, "session", None)
    client = (
        getattr(photos_service, "_private_client", None)
        if _can_use_typed_cloudkit(session)
        else None
    )
    return PhotoLibrary(
        photos_service,
        zone_id=PRIMARY_ZONE,
        client=client,
        asset_type=PhotoAsset,
        upload_url=getattr(photos_service, "_upload_url", None),
        photos_upload_url=getattr(photos_service, "_photos_upload_url", None),
        upload_hydration_timeout=getattr(photos_service, "_upload_hydration_timeout", 60.0),
        upload_hydration_interval=getattr(photos_service, "_upload_hydration_interval", 2.0),
        scope="private",
        check_indexing=False,
    )


def _build_unindexed_shared_libraries(photos_service: Any) -> list[Any]:
    """Discover Shared Library zones with check_indexing=False."""
    session = getattr(photos_service, "session", None)
    if not _can_use_typed_cloudkit(session):
        return []

    libs: list[Any] = []
    seen_zones: set[str] = set()
    private_client = getattr(photos_service, "_private_client", None)
    shared_client = getattr(photos_service, "_shared_client", None)

    if private_client is not None:
        try:
            private_zones = private_client.zones_list()
            for zone in private_zones.zones:
                if zone.deleted:
                    continue
                zone_name = zone.zoneID.zoneName
                if not _is_shared_library_zone_name(zone_name) or zone_name in seen_zones:
                    continue
                seen_zones.add(zone_name)
                libs.append(
                    PhotoLibrary(
                        photos_service,
                        zone_id=zone.zoneID.model_dump(exclude_none=True),
                        client=private_client,
                        upload_url=getattr(photos_service, "_upload_url", None),
                        upload_hydration_timeout=getattr(
                            photos_service, "_upload_hydration_timeout", 60.0
                        ),
                        upload_hydration_interval=getattr(
                            photos_service, "_upload_hydration_interval", 2.0
                        ),
                        scope="shared-library",
                        check_indexing=False,
                    )
                )
        except PyiCloudException:
            pass

    if shared_client is not None:
        try:
            shared_zones = shared_client.zones_list()
            for zone in shared_zones.zones:
                if zone.deleted:
                    continue
                zone_name = zone.zoneID.zoneName
                if zone_name in seen_zones:
                    continue
                seen_zones.add(zone_name)
                libs.append(
                    PhotoLibrary(
                        photos_service,
                        zone_id=zone.zoneID.model_dump(exclude_none=True),
                        client=shared_client,
                        upload_hydration_timeout=getattr(
                            photos_service, "_upload_hydration_timeout", 60.0
                        ),
                        upload_hydration_interval=getattr(
                            photos_service, "_upload_hydration_interval", 2.0
                        ),
                        scope="shared-library",
                        check_indexing=False,
                    )
                )
        except PyiCloudException:
            pass

    return libs


def get_favorites_album(
    api: PyiCloudService | Any,
    on_indexing_bypassed: Callable[[str], None] | None = None,
) -> tuple[Any, bool]:
    """Return (Favorites album, indexing_bypassed), falling back when CheckIndexingState != FINISHED."""
    try:
        return api.photos.albums["Favorites"], False
    except PyiCloudServiceNotActivatedException:
        if on_indexing_bypassed is not None:
            on_indexing_bypassed(
                "iCloud reported indexing in progress (CheckIndexingState != FINISHED); "
                "bypassing indexing gate to read available Favorites."
            )
        root_lib = _build_unindexed_root_library(api.photos)
        return root_lib.albums["Favorites"], True


def supports_typed_cloudkit(api: Any) -> bool:
    """Return True when the iCloud Photos service supports typed CloudKit library scans."""
    photos = getattr(api, "photos", None)
    if photos is None:
        return False
    session = getattr(photos, "session", None)
    return (
        getattr(photos, "_private_client", None) is not None
        and _can_use_typed_cloudkit(session)
    )


def _get_master_id(asset_rec: Any) -> str:
    ref = record_field_value(asset_rec, "masterRef")
    if isinstance(ref, dict):
        name = ref.get("recordName")
        if name:
            return str(name)
    name = getattr(ref, "recordName", None)
    if name:
        return str(name)
    return str(
        record_field_value(asset_rec, "recordName")
        or getattr(asset_rec, "recordName", "")
    )


def _asset_sort_key(asset_rec: Any) -> tuple[float, str]:
    val = record_field_value(asset_rec, "assetDate")
    if isinstance(val, (int, float)):
        ts = float(val)
    elif hasattr(val, "timestamp"):
        ts = float(val.timestamp()) * 1000.0
    else:
        ts = 0.0
    rec_name = str(
        record_field_value(asset_rec, "recordName")
        or getattr(asset_rec, "recordName", "")
    )
    return ts, rec_name


def _scan_library_favorites_cloudkit(
    library: Any,
    *,
    seen_photo_ids: set[str],
    include_live_photo_videos: bool,
    known_synced_ids: set[str] | None = None,
    cancel_event: threading.Event | None = None,
    scan_progress_cb: Callable[[int, int, str], None] | None = None,
) -> list[FavoriteItem]:
    """Scan all active assets via overlapping CloudKit windows to catch unindexed Favorites."""
    client = getattr(library, "_client", None)
    if client is None:
        raise ICloudAuthError("Typed CloudKit client unavailable on PhotoLibrary.")

    zone_id = getattr(library, "zone_id", PRIMARY_ZONE)
    zone_req = CKZoneIDReq(**zone_id)
    total_lib = int(
        client.batch_count(
            container_id=ObjectTypeEnum.ALL.value,
            zone_id=zone_id,
        )
    )

    assets_by_id: dict[str, Any] = {}
    masters_by_id: dict[str, Any] = {}

    if total_lib > 0:
        offsets = list(range(0, total_lib + _CLOUDKIT_PAGE_STEP, _CLOUDKIT_PAGE_STEP))
        if scan_progress_cb is not None:
            scan_progress_cb(0, total_lib, f"Deep scanning iCloud library (0 / {total_lib:,})...")

        def _fetch_window(offset: int) -> tuple[dict[str, Any], dict[str, Any]]:
            for attempt in range(2):
                if cancel_event is not None and cancel_event.is_set():
                    return {}, {}
                try:
                    resp = client.query(
                        query=list_query(
                            list_type=ListTypeEnum.DEFAULT,
                            direction=DirectionEnum.ASCENDING,
                            offset=offset,
                        ),
                        zone_id=zone_req,
                        results_limit=_CLOUDKIT_RESULTS_LIMIT,
                        desired_keys=_SCAN_DESIRED_KEYS,
                    )
                    win_assets: dict[str, Any] = {}
                    win_masters: dict[str, Any] = {}
                    for rec in resp.records:
                        if rec.recordType == "CPLAsset":
                            win_assets[rec.recordName] = rec
                        else:
                            win_masters[rec.recordName] = rec
                    return win_assets, win_masters
                except (PhotosAuthError, PhotosZoneNotFoundError):
                    raise
                except Exception:
                    if attempt == 1 or (cancel_event is not None and cancel_event.is_set()):
                        raise
                    time.sleep(0.5)
            return {}, {}

        completed_windows = 0
        with ThreadPoolExecutor(max_workers=_CLOUDKIT_SCAN_WORKERS) as pool:
            futures = [pool.submit(_fetch_window, off) for off in offsets]
            for fut in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    for pending in futures:
                        pending.cancel()
                    return []
                win_assets, win_masters = fut.result()
                assets_by_id.update(win_assets)
                masters_by_id.update(win_masters)
                completed_windows += 1
                if scan_progress_cb is not None and (
                    completed_windows % 5 == 0 or completed_windows == len(offsets)
                ):
                    scanned_count = min(total_lib, len(assets_by_id))
                    scan_progress_cb(
                        scanned_count,
                        total_lib,
                        f"Deep scanning iCloud library ({scanned_count:,} / {total_lib:,})...",
                    )

    if cancel_event is not None and cancel_event.is_set():
        return []

    fav_assets: dict[str, Any] = {}
    for asset_id, asset_rec in assets_by_id.items():
        if (
            record_field_value(asset_rec, "isFavorite") == 1
            and record_field_value(asset_rec, "isHidden") != 1
            and record_field_value(asset_rec, "isDeleted") != 1
            and record_field_value(asset_rec, "isExpunged") != 1
        ):
            fav_assets[asset_id] = asset_rec

    # Also check Bursts smart album in case non-key frames in burst stacks are favorited.
    try:
        burst_count = int(
            client.batch_count(
                container_id=ObjectTypeEnum.BURST.value,
                zone_id=zone_id,
            )
        )
    except PyiCloudException:
        burst_count = 0

    if burst_count > 0 and not (cancel_event is not None and cancel_event.is_set()):
        try:
            try:
                burst_album = library.albums[SmartAlbumEnum.BURSTS.value]
            except PyiCloudServiceNotActivatedException:
                unindexed_lib = PhotoLibrary(
                    library.service,
                    zone_id=zone_id,
                    client=client,
                    asset_type=getattr(library, "asset_type", PhotoAsset),
                    scope=getattr(library, "scope", "private"),
                    check_indexing=False,
                )
                burst_album = unindexed_lib.albums[SmartAlbumEnum.BURSTS.value]

            for photo in burst_album:
                if cancel_event is not None and cancel_event.is_set():
                    return []
                a_rec = getattr(photo, "asset_record", None) or getattr(photo, "_asset_record", None)
                m_rec = getattr(photo, "master_record", None) or getattr(photo, "_master_record", None)
                pid = getattr(photo, "id", None)
                if not pid or pid in fav_assets or a_rec is None:
                    continue
                if (
                    record_field_value(a_rec, "isFavorite") == 1
                    and record_field_value(a_rec, "isHidden") != 1
                    and record_field_value(a_rec, "isDeleted") != 1
                    and record_field_value(a_rec, "isExpunged") != 1
                ):
                    fav_assets[pid] = a_rec
                    if m_rec is not None:
                        masters_by_id[_get_master_id(a_rec)] = m_rec
        except (PhotosAuthError, PhotosZoneNotFoundError):
            raise
        except (KeyError, PyiCloudException):
            pass

    # Keep scan lightweight: only fetch _SCAN_DESIRED_KEYS for completely missing masters;
    # full download URLs are hydrated just-in-time right before transferring each unsynced file.
    missing_masters: list[str] = []
    seen_master_lookups: set[str] = set()
    for asset_id, asset_rec in fav_assets.items():
        if asset_id in seen_photo_ids:
            continue
        master_id = _get_master_id(asset_rec)
        if master_id and master_id not in masters_by_id and master_id not in seen_master_lookups:
            seen_master_lookups.add(master_id)
            missing_masters.append(master_id)

    for idx in range(0, len(missing_masters), _CLOUDKIT_LOOKUP_CHUNK):
        if cancel_event is not None and cancel_event.is_set():
            return []
        chunk = missing_masters[idx : idx + _CLOUDKIT_LOOKUP_CHUNK]
        lookup_resp = client.lookup(
            record_names=chunk,
            zone_id=zone_req,
            desired_keys=_SCAN_DESIRED_KEYS,
        )
        for rec in lookup_resp.records:
            masters_by_id[rec.recordName] = rec

    ordered_ids = sorted(
        fav_assets.keys(),
        key=lambda aid: _asset_sort_key(fav_assets[aid]),
        reverse=True,
    )

    items: list[FavoriteItem] = []
    for asset_id in ordered_ids:
        if asset_id in seen_photo_ids:
            continue
        asset_rec = fav_assets[asset_id]
        master_rec = masters_by_id.get(_get_master_id(asset_rec))
        if master_rec is None:
            continue
        seen_photo_ids.add(asset_id)
        photo = PhotoAsset(library.service, master_rec, asset_rec, library=library)
        items.extend(
            _photo_to_favorite_items(
                photo,
                include_live_photo_videos=include_live_photo_videos,
            )
        )
    return items


def _hydrate_photo_asset(photo: Any) -> Any:
    """Fetch full PHOTO_DESIRED_KEYS for a deferred CloudKit PhotoAsset before download."""
    lib = getattr(photo, "_library", None)
    client = getattr(lib, "_client", None) if lib is not None else None
    master_rec = getattr(photo, "_master_record", None)
    asset_rec = getattr(photo, "_asset_record", None)
    if lib is None or client is None or asset_rec is None:
        return photo

    master_id = getattr(photo, "master_id", None) or (
        getattr(master_rec, "recordName", None) if master_rec is not None else None
    )
    if not master_id:
        return photo

    zone_id = getattr(lib, "zone_id", PRIMARY_ZONE)
    resp = client.lookup(
        record_names=[master_id],
        zone_id=CKZoneIDReq(**zone_id),
        desired_keys=PHOTO_DESIRED_KEYS,
    )
    recs_by_name = {rec.recordName: rec for rec in resp.records}
    new_master = recs_by_name.get(master_id, master_rec)
    if new_master is None:
        return photo
    return PhotoAsset(photo._service, new_master, asset_rec, library=lib)


def estimate_favorites_total(
    api: PyiCloudService | Any,
    *,
    include_shared_library: bool = False,
) -> int | None:
    """Return an approximate total item count for the iCloud Favorites album(s)."""
    try:
        fav_album, bypassed = get_favorites_album(api)
        total = int(len(fav_album))
        if include_shared_library:
            if not bypassed:
                try:
                    libraries = getattr(api.photos, "libraries", {}) or {}
                    shared_libs = [
                        lib for key, lib in libraries.items() if str(key).startswith("shared:")
                    ]
                except PyiCloudServiceNotActivatedException:
                    shared_libs = _build_unindexed_shared_libraries(api.photos)
            else:
                shared_libs = _build_unindexed_shared_libraries(api.photos)
            for lib in shared_libs:
                try:
                    shared_favs = (
                        lib.albums.get("Favorites")
                        if hasattr(lib.albums, "get")
                        else lib.albums["Favorites"]
                    )
                    if shared_favs is not None:
                        total += int(len(shared_favs))
                except Exception:
                    continue
        return total
    except Exception:
        return None


def iter_favorite_items(
    api: PyiCloudService | Any,
    *,
    include_shared_library: bool = False,
    include_live_photo_videos: bool = False,
    on_indexing_bypassed: Callable[[str], None] | None = None,
    known_synced_ids: set[str] | None = None,
    cancel_event: threading.Event | None = None,
    scan_progress_cb: Callable[[int, int, str], None] | None = None,
    on_total_discovered: Callable[[int], None] | None = None,
) -> Iterator[FavoriteItem]:
    """Iterate exclusively over iCloud Favorites (private and optional shared libraries)."""
    seen_photo_ids: set[str] = set()
    try:
        if supports_typed_cloudkit(api):
            photos = api.photos
            bypassed = False
            try:
                libraries = getattr(photos, "libraries", {}) or {}
                root_lib = (
                    libraries.get("root")
                    or libraries.get("private")
                    or _build_unindexed_root_library(photos)
                )
                shared_libs = [
                    library
                    for key, library in libraries.items()
                    if str(key).startswith("shared:")
                ]
            except PyiCloudServiceNotActivatedException:
                bypassed = True
                if on_indexing_bypassed is not None:
                    on_indexing_bypassed(
                        "iCloud reported indexing in progress (CheckIndexingState != FINISHED); "
                        "bypassing indexing gate to read available Favorites."
                    )
                root_lib = _build_unindexed_root_library(photos)
                shared_libs = _build_unindexed_shared_libraries(photos)

            all_items = _scan_library_favorites_cloudkit(
                root_lib,
                seen_photo_ids=seen_photo_ids,
                include_live_photo_videos=include_live_photo_videos,
                known_synced_ids=known_synced_ids,
                cancel_event=cancel_event,
                scan_progress_cb=scan_progress_cb,
            )

            if include_shared_library and not (cancel_event is not None and cancel_event.is_set()):
                if bypassed and not shared_libs:
                    shared_libs = _build_unindexed_shared_libraries(photos)
                for library in shared_libs:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if getattr(library, "_client", None) is not None:
                        all_items.extend(
                            _scan_library_favorites_cloudkit(
                                library,
                                seen_photo_ids=seen_photo_ids,
                                include_live_photo_videos=include_live_photo_videos,
                                known_synced_ids=known_synced_ids,
                                cancel_event=cancel_event,
                                scan_progress_cb=scan_progress_cb,
                            )
                        )
                    else:
                        try:
                            shared_favs = (
                                library.albums.get("Favorites")
                                if hasattr(library.albums, "get")
                                else library.albums["Favorites"]
                            )
                        except (KeyError, PyiCloudServiceNotActivatedException):
                            continue
                        if shared_favs is not None:
                            all_items.extend(
                                _iter_album_favorites(
                                    shared_favs,
                                    seen_photo_ids=seen_photo_ids,
                                    include_live_photo_videos=include_live_photo_videos,
                                )
                            )

            if cancel_event is not None and cancel_event.is_set():
                return

            if on_total_discovered is not None:
                on_total_discovered(len(all_items))

            yield from all_items
            return

        favorites_album, bypassed = get_favorites_album(
            api,
            on_indexing_bypassed=on_indexing_bypassed,
        )
        yield from _iter_album_favorites(
            favorites_album,
            seen_photo_ids=seen_photo_ids,
            include_live_photo_videos=include_live_photo_videos,
        )
        if include_shared_library:
            shared_libs = []
            if not bypassed:
                try:
                    libraries = getattr(api.photos, "libraries", {}) or {}
                    shared_libs = [
                        library
                        for key, library in libraries.items()
                        if str(key).startswith("shared:")
                    ]
                except PyiCloudServiceNotActivatedException:
                    if on_indexing_bypassed is not None:
                        on_indexing_bypassed(
                            "iCloud reported indexing in progress (CheckIndexingState != FINISHED); "
                            "bypassing indexing gate to read available Favorites."
                        )
                    shared_libs = _build_unindexed_shared_libraries(api.photos)
            else:
                shared_libs = _build_unindexed_shared_libraries(api.photos)

            for library in shared_libs:
                try:
                    shared_favs = (
                        library.albums.get("Favorites")
                        if hasattr(library.albums, "get")
                        else library.albums["Favorites"]
                    )
                except (KeyError, PyiCloudServiceNotActivatedException):
                    continue
                if shared_favs is None:
                    continue
                yield from _iter_album_favorites(
                    shared_favs,
                    seen_photo_ids=seen_photo_ids,
                    include_live_photo_videos=include_live_photo_videos,
                )
    except (PhotosAuthError, PhotosZoneNotFoundError, PhotosApiError, PhotosServiceException) as exc:
        raise ICloudAuthError(_format_photos_error(exc)) from exc
    except KeyError as exc:
        raise ICloudAuthError("Could not find the 'Favorites' album in iCloud Photos.") from exc


def _apply_hydrated_photo(item: FavoriteItem, photo: Any) -> None:
    """Update a FavoriteItem's metadata after hydrating or refreshing its PhotoAsset."""
    item.raw_asset = photo
    if item.version_key == "original_video":
        vid_meta = (getattr(photo, "versions", None) or {}).get("original_video") or {}
        if vid_meta.get("filename"):
            item.filename = str(vid_meta["filename"])
        if vid_meta.get("size") is not None:
            item.size_bytes = int(vid_meta["size"])
        return

    new_key, new_filename, new_size = _select_version_and_meta(
        photo,
        photo_id=item.icloud_id,
        item_type=item.item_type,
    )
    item.version_key = new_key
    item.filename = new_filename
    item.size_bytes = new_size


def _is_expired_cdn_download_error(exc: Exception) -> bool:
    """Return True when iCloud asset CDN download URL has expired (HTTP 410 / CDN 403)."""
    if isinstance(exc, (PhotosAuthError, PhotosZoneNotFoundError)):
        return False
    lower = str(exc).lower()
    if "410" in lower:
        return True
    return "icloud-content.com" in lower and (
        "403" in lower or "expired" in lower or "gone" in lower
    )


def download_favorite_bytes(item: FavoriteItem) -> bytes:
    """Download raw media bytes for a FavoriteItem from iCloud Photos, refreshing expired CDN links."""
    try:
        photo = item.raw_asset
        versions = getattr(photo, "versions", None) or {}
        has_typed_client = getattr(getattr(photo, "_library", None), "_client", None) is not None
        if not (versions.get(item.version_key) or {}).get("url") and has_typed_client:
            _apply_hydrated_photo(item, _hydrate_photo_asset(photo))

        try:
            data = item.raw_asset.download(item.version_key)
        except (PhotosAuthError, PhotosZoneNotFoundError):
            raise
        except (PhotosApiError, PhotosServiceException, PyiCloudException) as exc:
            if not _is_expired_cdn_download_error(exc):
                raise
            current_photo = item.raw_asset
            if getattr(getattr(current_photo, "_library", None), "_client", None) is not None:
                _apply_hydrated_photo(item, _hydrate_photo_asset(current_photo))
            elif hasattr(current_photo, "_refresh_from_library"):
                current_photo._refresh_from_library()
                _apply_hydrated_photo(item, current_photo)
            else:
                raise
            data = item.raw_asset.download(item.version_key)
    except (PhotosAuthError, PhotosZoneNotFoundError, PhotosApiError, PhotosServiceException, PyiCloudException) as exc:
        raise RuntimeError(_format_photos_error(exc)) from exc

    if not data:
        raise RuntimeError(
            f"iCloud returned empty bytes for {item.filename} (version={item.version_key})."
        )
    return bytes(data)


_SMART_ALBUM_NAMES: set[str] = {e.value for e in SmartAlbumEnum} | {"All Photos"}


def discover_user_albums(
    api: PyiCloudService | Any,
    *,
    include_shared_library: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Discover regular user-created iCloud albums, returning (metadata_list, album_map_by_id)."""
    photos = getattr(api, "photos", None)
    if photos is None:
        return [], {}

    album_meta: list[dict[str, Any]] = []
    album_map: dict[str, Any] = {}
    seen_ids: set[str] = set()

    def _collect_from_container(container: Any, *, scope: str) -> None:
        if container is None:
            return
        if isinstance(container, dict):
            entries: list[tuple[str | None, Any]] = list(container.items())
        else:
            entries = [(None, item) for item in container]

        for key_hint, album in entries:
            if album is None:
                continue
            if isinstance(album, PhotoAlbumFolder) or type(album).__name__ == "PhotoAlbumFolder":
                continue

            is_typed_album = isinstance(album, PhotoAlbum)
            name = str(
                getattr(album, "name", None)
                or (key_hint if key_hint is not None else str(album))
            ).strip()
            if not name:
                continue

            if not is_typed_album:
                # For untyped/mock album containers, skip built-in Smart Albums.
                if name in _SMART_ALBUM_NAMES:
                    continue
                if getattr(album, "id", None) is None and not isinstance(container, dict):
                    continue

            album_id = str(getattr(album, "id", None) or name).strip()
            if not album_id or album_id in seen_ids:
                continue

            try:
                fullname = str(getattr(album, "fullname", None) or name).strip() or name
            except Exception:
                fullname = name

            seen_ids.add(album_id)
            album_map[album_id] = album
            album_meta.append(
                {
                    "id": album_id,
                    "name": name,
                    "fullname": fullname,
                    "scope": scope,
                }
            )

    try:
        if supports_typed_cloudkit(api):
            try:
                libraries = getattr(photos, "libraries", {}) or {}
                root_lib = (
                    libraries.get("root")
                    or libraries.get("private")
                    or _build_unindexed_root_library(photos)
                )
                shared_libs = [
                    lib for key, lib in libraries.items() if str(key).startswith("shared:")
                ]
            except PyiCloudServiceNotActivatedException:
                root_lib = _build_unindexed_root_library(photos)
                shared_libs = _build_unindexed_shared_libraries(photos)

            server_albums_fn = getattr(root_lib, "server_albums", None)
            root_container = (
                server_albums_fn()
                if callable(server_albums_fn)
                else getattr(root_lib, "albums", None)
            )
            _collect_from_container(root_container, scope="private")

            if include_shared_library:
                for slib in shared_libs:
                    try:
                        s_fn = getattr(slib, "server_albums", None)
                        s_cont = s_fn() if callable(s_fn) else getattr(slib, "albums", None)
                        _collect_from_container(s_cont, scope="shared")
                    except (PyiCloudException, KeyError):
                        continue
        else:
            _collect_from_container(getattr(photos, "albums", None), scope="private")
    except (PhotosAuthError, PhotosZoneNotFoundError, PhotosApiError, PhotosServiceException) as exc:
        raise ICloudAuthError(_format_photos_error(exc)) from exc

    album_meta.sort(key=lambda a: (a["fullname"].lower(), a["id"]))
    return album_meta, album_map


def iter_album_items(
    album: Any,
    *,
    include_live_photo_videos: bool = False,
) -> Iterator[FavoriteItem]:
    """Iterate media items in one user-created iCloud album."""
    seen_photo_ids: set[str] = set()
    try:
        yield from _iter_album_favorites(
            album,
            seen_photo_ids=seen_photo_ids,
            include_live_photo_videos=include_live_photo_videos,
        )
    except (PhotosAuthError, PhotosZoneNotFoundError, PhotosApiError, PhotosServiceException) as exc:
        raise ICloudAuthError(_format_photos_error(exc)) from exc
