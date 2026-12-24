"""Google Photos Library API OAuth flow and REST client (post-March 2025 scopes)."""

from __future__ import annotations

import json
import mimetypes
import os
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from google.auth.exceptions import RefreshError
from google.auth.transport.requests import AuthorizedSession, Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow

from favsync.config import SecretStore

PHOTOS_API_BASE = "https://photoslibrary.googleapis.com/v1"
DEFAULT_REDIRECT_URI = "http://localhost:8765/api/google/oauth/callback"

# Legacy scopes (photoslibrary, photoslibrary.readonly, photoslibrary.sharing) were removed on March 31, 2025.
GOOGLE_PHOTOS_SCOPES = [
    "https://www.googleapis.com/auth/photoslibrary.appendonly",
    "https://www.googleapis.com/auth/photoslibrary.readonly.appcreateddata",
    "https://www.googleapis.com/auth/photoslibrary.edit.appcreateddata",
]

RAW_UPLOAD_LIMIT_BYTES = 25 * 1024 * 1024
RESUMABLE_CHUNK_BYTES = 8 * 1024 * 1024

EXT_MIME_MAP: dict[str, str] = {
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".jxl": "image/jxl",
    ".avif": "image/avif",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".tif": "image/tiff",
    ".tiff": "image/tiff",
    ".bmp": "image/bmp",
    ".dng": "image/x-adobe-dng",
    ".mov": "video/quicktime",
    ".mp4": "video/mp4",
    ".m4v": "video/x-m4v",
}


class GooglePhotosAPIError(Exception):
    """Raised when Google Photos Library API returns an error or unexpected response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GoogleAuthError(GooglePhotosAPIError):
    """Raised when Google Photos OAuth credentials are missing, expired, or revoked."""

    def __init__(self, message: str, status_code: int | None = 401) -> None:
        super().__init__(message, status_code=status_code)


def is_invalid_grant_error(exc: BaseException) -> bool:
    """Return True when an exception represents an expired or revoked OAuth refresh token."""
    if isinstance(exc, RefreshError):
        return True
    text = str(exc).lower()
    return "invalid_grant" in text or "token has been expired or revoked" in text


def guess_mime_type(filename: str) -> str:
    """Determine MIME type for an uploaded photo or video filename."""
    ext = Path(filename).suffix.lower()
    if ext in EXT_MIME_MAP:
        return EXT_MIME_MAP[ext]
    guessed, _ = mimetypes.guess_type(filename)
    return guessed or "application/octet-stream"


def validate_client_config(raw: str | dict[str, Any]) -> dict[str, Any]:
    """Validate and parse a Google Cloud OAuth client_secret.json payload."""
    if isinstance(raw, str):
        try:
            config = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in client_secret.json: {exc}") from exc
    elif isinstance(raw, dict):
        config = raw
    else:
        raise ValueError("client_secret payload must be JSON text or a dictionary.")

    if not isinstance(config, dict):
        raise ValueError("client_secret JSON must be an object.")

    section = config.get("installed") or config.get("web")
    if not isinstance(section, dict):
        raise ValueError(
            "client_secret.json must contain an 'installed' (Desktop app) or 'web' configuration object."
        )
    if not section.get("client_id") or not section.get("client_secret"):
        raise ValueError(
            "client_secret.json is missing 'client_id' or 'client_secret'."
        )
    return config


def extract_code_from_input(user_input: str) -> tuple[str, str | None]:
    """Extract (code, state) from either a full OAuth redirect URL or a raw code string."""
    cleaned = user_input.strip()
    if not cleaned:
        raise ValueError("Authorization code or redirect URL cannot be empty.")

    if cleaned.startswith(("http://", "https://")) or "code=" in cleaned:
        if cleaned.startswith(("http://", "https://")):
            query = urlparse(cleaned).query
        elif "?" in cleaned:
            query = cleaned.split("?", 1)[1]
        else:
            query = cleaned
        params = parse_qs(query)
        if "error" in params and params["error"]:
            raise ValueError(f"Google OAuth returned error: {params['error'][0]}")
        codes = params.get("code")
        if not codes or not codes[0].strip():
            raise ValueError("Could not find 'code' parameter in the provided URL.")
        states = params.get("state")
        state = states[0].strip() if states and states[0].strip() else None
        return codes[0].strip(), state

    return cleaned, None


class GoogleOAuthManager:
    """Manages OAuth authorization URL creation and token exchange (local + remote browser)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pending: dict[str, Any] | None = None

    def start_oauth(
        self,
        client_config: dict[str, Any],
        *,
        redirect_uri: str = DEFAULT_REDIRECT_URI,
        secret_store: SecretStore | None = None,
    ) -> tuple[str, str]:
        """Generate an OAuth authorization URL and retain PKCE/state metadata."""
        config = validate_client_config(client_config)
        flow = Flow.from_client_config(
            config,
            scopes=GOOGLE_PHOTOS_SCOPES,
            redirect_uri=redirect_uri,
        )
        auth_url, state = flow.authorization_url(
            access_type="offline",
            include_granted_scopes="true",
            prompt="consent",
        )
        pending = {
            "state": state,
            "code_verifier": flow.code_verifier,
            "redirect_uri": redirect_uri,
            "auth_url": auth_url,
        }
        with self._lock:
            self._pending = pending
            if secret_store is not None:
                secret_store.update(google_oauth_pending=pending)
        return auth_url, state

    def finish_oauth(
        self,
        client_config: dict[str, Any],
        code_or_url: str,
        *,
        expected_state: str | None = None,
        secret_store: SecretStore | None = None,
    ) -> Credentials:
        """Complete OAuth using a pasted redirect URL or authorization code."""
        config = validate_client_config(client_config)
        code, returned_state = extract_code_from_input(code_or_url)

        with self._lock:
            pending = self._pending
            if pending is None and secret_store is not None:
                pending = secret_store.load().get("google_oauth_pending")

        saved_state = pending.get("state") if isinstance(pending, dict) else None
        effective_expected_state = expected_state or saved_state
        if (
            effective_expected_state
            and returned_state
            and effective_expected_state != returned_state
        ):
            raise ValueError("OAuth state mismatch. Please start Google authorization again.")

        redirect_uri = (
            pending.get("redirect_uri", DEFAULT_REDIRECT_URI)
            if isinstance(pending, dict)
            else DEFAULT_REDIRECT_URI
        )
        code_verifier = pending.get("code_verifier") if isinstance(pending, dict) else None

        flow = Flow.from_client_config(
            config,
            scopes=GOOGLE_PHOTOS_SCOPES,
            redirect_uri=redirect_uri,
            state=effective_expected_state,
        )
        if code_verifier:
            flow.code_verifier = code_verifier

        # Allow Google to return previously granted scopes alongside our 3 Photos scopes.
        prev_relax = os.environ.get("OAUTHLIB_RELAX_TOKEN_SCOPE")
        os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
        try:
            flow.fetch_token(code=code)
        finally:
            if prev_relax is None:
                os.environ.pop("OAUTHLIB_RELAX_TOKEN_SCOPE", None)
            else:
                os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = prev_relax

        creds = flow.credentials
        with self._lock:
            self._pending = None
            if secret_store is not None:
                secret_store.update(google_token=creds.to_json())
                secret_store.delete("google_oauth_pending")
        return creds


def load_google_credentials(secret_store: SecretStore) -> Credentials | None:
    """Load persisted Google OAuth Credentials from SecretStore, if present."""
    secrets = secret_store.load()
    token_raw = secrets.get("google_token")
    if not token_raw:
        return None
    if isinstance(token_raw, dict):
        info = token_raw
    else:
        info = json.loads(token_raw)
    return Credentials.from_authorized_user_info(info, scopes=GOOGLE_PHOTOS_SCOPES)


def _chunked(items: list[str], size: int = 50) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


class GooglePhotosClient:
    """REST client for Google Photos Library API app-created data & uploads."""

    def __init__(
        self,
        credentials: Credentials,
        *,
        secret_store: SecretStore | None = None,
        session: Any | None = None,
    ) -> None:
        self.credentials = credentials
        self.secret_store = secret_store
        self.session = session or AuthorizedSession(credentials)
        self._last_saved_token = getattr(credentials, "token", None)

    @classmethod
    def from_secret_store(cls, secret_store: SecretStore) -> GooglePhotosClient:
        """Construct a GooglePhotosClient from stored credentials."""
        creds = load_google_credentials(secret_store)
        if creds is None:
            raise GoogleAuthError(
                "Google Photos is not authorized yet. Connect Google Photos first."
            )
        if creds.expired and creds.refresh_token:
            try:
                creds.refresh(Request())
            except Exception as exc:
                if is_invalid_grant_error(exc):
                    raise GoogleAuthError(
                        "Google Photos authorization has expired or been revoked. Reconnect Google Photos to resume syncing."
                    ) from exc
                raise
            secret_store.update(google_token=creds.to_json())
        return cls(creds, secret_store=secret_store)

    def _persist_if_refreshed(self) -> None:
        if self.secret_store is None:
            return
        current_token = getattr(self.credentials, "token", None)
        if current_token and current_token != self._last_saved_token:
            self.secret_store.update(google_token=self.credentials.to_json())
            self._last_saved_token = current_token

    def _request(
        self,
        method: str,
        url: str,
        *,
        timeout: int = 120,
        **kwargs: Any,
    ) -> Any:
        try:
            resp = self.session.request(method, url, timeout=timeout, **kwargs)
        except Exception as exc:
            if is_invalid_grant_error(exc):
                raise GoogleAuthError(
                    "Google Photos authorization has expired or been revoked. Reconnect Google Photos to resume syncing."
                ) from exc
            raise
        self._persist_if_refreshed()
        return resp

    def _raise_for_response(self, resp: Any, context: str) -> None:
        if 200 <= resp.status_code < 300:
            return
        detail = ""
        try:
            payload = resp.json()
            err = payload.get("error", {})
            detail = err.get("message") or json.dumps(payload)
        except Exception:
            detail = (getattr(resp, "text", "") or "")[:300]
        raise GooglePhotosAPIError(
            f"{context} failed (HTTP {resp.status_code}): {detail}",
            status_code=resp.status_code,
        )

    def ensure_album(self, title: str, cached_album_id: str | None = None) -> str:
        """Return an app-created album matching title, creating it if needed."""
        clean_title = title.strip()
        if not clean_title:
            raise ValueError("Album title cannot be empty.")

        if cached_album_id:
            resp = self._request("GET", f"{PHOTOS_API_BASE}/albums/{cached_album_id}")
            if resp.status_code == 200 and resp.json().get("title") == clean_title:
                return cached_album_id

        page_token: str | None = None
        while True:
            params: dict[str, Any] = {"pageSize": 50}
            if page_token:
                params["pageToken"] = page_token
            resp = self._request("GET", f"{PHOTOS_API_BASE}/albums", params=params)
            self._raise_for_response(resp, "Listing app-created albums")
            payload = resp.json()
            for album in payload.get("albums", []):
                if album.get("title") == clean_title and album.get("id"):
                    return str(album["id"])
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        create_resp = self._request(
            "POST",
            f"{PHOTOS_API_BASE}/albums",
            json={"album": {"title": clean_title}},
        )
        self._raise_for_response(create_resp, f"Creating album '{clean_title}'")
        album_id = create_resp.json().get("id")
        if not album_id:
            raise GooglePhotosAPIError("Google Photos did not return an album ID on creation.")
        return str(album_id)

    def upload_bytes(self, data: bytes, filename: str) -> str:
        """Upload raw media bytes and return a Google Photos uploadToken."""
        mime_type = guess_mime_type(filename)
        if len(data) <= RAW_UPLOAD_LIMIT_BYTES:
            resp = self._request(
                "POST",
                f"{PHOTOS_API_BASE}/uploads",
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Goog-Upload-Protocol": "raw",
                    "X-Goog-Upload-Content-Type": mime_type,
                },
                data=data,
                timeout=300,
            )
            self._raise_for_response(resp, f"Uploading '{filename}'")
            token = resp.text.strip()
            if not token:
                raise GooglePhotosAPIError(
                    f"Empty upload token returned by Google Photos for '{filename}'."
                )
            return token

        # Resumable upload for large videos/photos (> 25 MiB).
        start_resp = self._request(
            "POST",
            f"{PHOTOS_API_BASE}/uploads",
            headers={
                "Content-Length": "0",
                "X-Goog-Upload-Protocol": "resumable",
                "X-Goog-Upload-Command": "start",
                "X-Goog-Upload-Header-Content-Length": str(len(data)),
                "X-Goog-Upload-Content-Type": mime_type,
            },
            timeout=120,
        )
        self._raise_for_response(start_resp, f"Starting resumable upload for '{filename}'")
        upload_url = start_resp.headers.get("X-Goog-Upload-URL") or start_resp.headers.get(
            "x-goog-upload-url"
        )
        if not upload_url:
            raise GooglePhotosAPIError(
                f"Google Photos did not return X-Goog-Upload-URL for '{filename}'."
            )

        offset = 0
        total = len(data)
        while offset < total:
            end = min(offset + RESUMABLE_CHUNK_BYTES, total)
            chunk = data[offset:end]
            is_final = end == total
            cmd = "upload, finalize" if is_final else "upload"
            chunk_resp = self._request(
                "POST",
                upload_url,
                headers={
                    "X-Goog-Upload-Offset": str(offset),
                    "X-Goog-Upload-Command": cmd,
                    "Content-Length": str(len(chunk)),
                },
                data=chunk,
                timeout=300,
            )
            self._raise_for_response(
                chunk_resp, f"Uploading chunk for '{filename}' at offset {offset}"
            )
            if is_final:
                token = chunk_resp.text.strip()
                if not token:
                    raise GooglePhotosAPIError(
                        f"Empty upload token on final chunk for '{filename}'."
                    )
                return token
            offset = end

        raise GooglePhotosAPIError(f"Resumable upload ended unexpectedly for '{filename}'.")

    def create_media_item(
        self,
        upload_token: str,
        filename: str,
        *,
        album_id: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        """Register an uploaded media token via mediaItems:batchCreate."""
        simple_item: dict[str, Any] = {
            "uploadToken": upload_token,
            "fileName": filename,
        }
        new_item: dict[str, Any] = {"simpleMediaItem": simple_item}
        if description:
            new_item["description"] = description

        body: dict[str, Any] = {"newMediaItems": [new_item]}
        if album_id:
            body["albumId"] = album_id

        resp = self._request(
            "POST",
            f"{PHOTOS_API_BASE}/mediaItems:batchCreate",
            json=body,
        )
        self._raise_for_response(resp, f"Creating media item '{filename}'")
        results = resp.json().get("newMediaItemResults", [])
        if not results:
            raise GooglePhotosAPIError(
                f"batchCreate returned no results for '{filename}'."
            )
        item_res = results[0]
        status = item_res.get("status", {})
        status_code = status.get("code", 0)
        if status_code != 0 or "mediaItem" not in item_res:
            msg = status.get("message") or "Unknown error"
            raise GooglePhotosAPIError(
                f"Failed creating '{filename}' in Google Photos (code={status_code}): {msg}",
                status_code=status_code if isinstance(status_code, int) else None,
            )
        return dict(item_res["mediaItem"])

    def add_to_album(self, album_id: str, media_item_ids: list[str]) -> None:
        """Add existing app-created media items to an app-created album (chunks of 50)."""
        for batch in _chunked(media_item_ids, 50):
            resp = self._request(
                "POST",
                f"{PHOTOS_API_BASE}/albums/{album_id}:batchAddMediaItems",
                json={"mediaItemIds": batch},
            )
            self._raise_for_response(resp, f"Adding {len(batch)} item(s) to album {album_id}")

    def remove_from_album(self, album_id: str, media_item_ids: list[str]) -> None:
        """Remove media items from an app-created album in chunks of 50."""
        for batch in _chunked(media_item_ids, 50):
            resp = self._request(
                "POST",
                f"{PHOTOS_API_BASE}/albums/{album_id}:batchRemoveMediaItems",
                json={"mediaItemIds": batch},
            )
            self._raise_for_response(
                resp, f"Removing {len(batch)} item(s) from album {album_id}"
            )
