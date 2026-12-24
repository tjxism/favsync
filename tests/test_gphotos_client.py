"""Tests for Google Photos OAuth parsing, MIME detection, upload, batchCreate, and chunking."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from google.auth.exceptions import RefreshError

from favsync.gphotos_client import (
    PHOTOS_API_BASE,
    GoogleAuthError,
    GooglePhotosAPIError,
    GooglePhotosClient,
    extract_code_from_input,
    guess_mime_type,
    is_invalid_grant_error,
)


def test_extract_code_from_input() -> None:
    code, state = extract_code_from_input(
        "http://localhost:8765/api/google/oauth/callback?state=xyz123&code=4/0AX4XfWh_abc&scope=https://www.googleapis.com/auth/photoslibrary.appendonly"
    )
    assert code == "4/0AX4XfWh_abc"
    assert state == "xyz123"

    code2, state2 = extract_code_from_input(
        "http://localhost:8765/api/google/oauth/callback?code=4/onlycode"
    )
    assert code2 == "4/onlycode"
    assert state2 is None

    code3, state3 = extract_code_from_input("  4/raw_auth_code_only  ")
    assert code3 == "4/raw_auth_code_only"
    assert state3 is None

    with pytest.raises(ValueError):
        extract_code_from_input("   ")

    with pytest.raises(ValueError, match="access_denied"):
        extract_code_from_input("http://localhost:8765/api/google/oauth/callback?error=access_denied")


def test_guess_mime_type() -> None:
    assert guess_mime_type("IMG_1234.HEIC") == "image/heic"
    assert guess_mime_type("clip.MOV") == "video/quicktime"
    assert guess_mime_type("snap.jpg") == "image/jpeg"
    assert guess_mime_type("raw.DNG") == "image/x-adobe-dng"
    assert guess_mime_type("photo.png") == "image/png"


@dataclass
class FakeResponse:
    status_code: int
    _json: dict[str, Any] = field(default_factory=dict)
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> dict[str, Any]:
        return self._json


class FakeAuthorizedSession:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        return self.handler(method, url, **kwargs)


class FakeCreds:
    token = "tok-1"

    def to_json(self) -> str:
        return "{}"


def test_ensure_album_cached_listed_and_created() -> None:
    def handler(method: str, url: str, **kwargs: Any) -> FakeResponse:
        if method == "GET" and url == f"{PHOTOS_API_BASE}/albums/alb-cached":
            return FakeResponse(200, {"id": "alb-cached", "title": "iPhone Favorites"})
        if method == "GET" and url == f"{PHOTOS_API_BASE}/albums":
            token = (kwargs.get("params") or {}).get("pageToken")
            if not token:
                return FakeResponse(200, {"albums": [{"id": "a1", "title": "Other"}], "nextPageToken": "p2"})
            return FakeResponse(200, {"albums": [{"id": "a2", "title": "Found Album"}]})
        if method == "POST" and url == f"{PHOTOS_API_BASE}/albums":
            return FakeResponse(200, {"id": "a-new", "title": kwargs["json"]["album"]["title"]})
        raise AssertionError(f"Unexpected request: {method} {url}")

    client = GooglePhotosClient(FakeCreds(), session=FakeAuthorizedSession(handler))  # type: ignore[arg-type]

    assert client.ensure_album("iPhone Favorites", cached_album_id="alb-cached") == "alb-cached"
    assert client.ensure_album("Found Album") == "a2"
    assert client.ensure_album("Brand New") == "a-new"


def test_upload_bytes_and_create_media_item_protobuf_status() -> None:
    def handler(method: str, url: str, **kwargs: Any) -> FakeResponse:
        if url == f"{PHOTOS_API_BASE}/uploads":
            # Ensure non-Latin-1 filename is NOT placed into HTTP headers
            headers = kwargs.get("headers") or {}
            assert "X-Goog-Upload-File-Name" not in headers
            assert headers["X-Goog-Upload-Content-Type"] == "image/heic"
            return FakeResponse(200, text="upload-token-xyz")
        if url == f"{PHOTOS_API_BASE}/mediaItems:batchCreate":
            item = kwargs["json"]["newMediaItems"][0]["simpleMediaItem"]
            if item["fileName"] == "bad.HEIC":
                return FakeResponse(
                    200,
                    {
                        "newMediaItemResults": [
                            {"status": {"code": 3, "message": "Invalid media format"}}
                        ]
                    },
                )
            # Protobuf JSON omits "code": 0 on success!
            return FakeResponse(
                200,
                {
                    "newMediaItemResults": [
                        {
                            "uploadToken": item["uploadToken"],
                            "status": {"message": "Success"},
                            "mediaItem": {
                                "id": "gp-media-1",
                                "productUrl": "https://photos.google.com/lr/photo/gp-media-1",
                                "filename": item["fileName"],
                            },
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected request: {method} {url}")

    client = GooglePhotosClient(FakeCreds(), session=FakeAuthorizedSession(handler))  # type: ignore[arg-type]
    token = client.upload_bytes(b"heic-bytes", "旅行写真.HEIC")
    assert token == "upload-token-xyz"

    media = client.create_media_item(token, "旅行写真.HEIC", album_id="alb-1")
    assert media["id"] == "gp-media-1"

    with pytest.raises(GooglePhotosAPIError, match="Invalid media format"):
        client.create_media_item(token, "bad.HEIC")


def test_remove_from_album_chunks_at_50() -> None:
    session = FakeAuthorizedSession(lambda _m, _u, **_kw: FakeResponse(200, {}))
    client = GooglePhotosClient(FakeCreds(), session=session)  # type: ignore[arg-type]

    ids = [f"item-{i}" for i in range(120)]
    client.remove_from_album("alb-1", ids)

    assert len(session.calls) == 3
    assert [len(c["json"]["mediaItemIds"]) for c in session.calls] == [50, 50, 20]
    assert all(c["url"] == f"{PHOTOS_API_BASE}/albums/alb-1:batchRemoveMediaItems" for c in session.calls)


def test_is_invalid_grant_error() -> None:
    assert is_invalid_grant_error(
        RefreshError("invalid_grant: Token has been expired or revoked.")
    )
    assert is_invalid_grant_error(
        RuntimeError("('invalid_grant: Token has been expired or revoked.',)")
    )
    assert not is_invalid_grant_error(RuntimeError("network timeout"))


def test_request_raises_google_auth_error_on_refresh_error() -> None:
    def failing_handler(_m: str, _u: str, **_kw: Any) -> FakeResponse:
        raise RefreshError("invalid_grant: Token has been expired or revoked.")

    client = GooglePhotosClient(FakeCreds(), session=FakeAuthorizedSession(failing_handler))  # type: ignore[arg-type]
    with pytest.raises(GoogleAuthError, match="expired or been revoked"):
        client.ensure_album("iPhone Favorites")
