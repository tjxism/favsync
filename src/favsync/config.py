"""Configuration, data directory management, and encrypted secret storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


def get_data_dir() -> Path:
    """Return the data directory path, respecting FAVSYNC_DATA_DIR."""
    env_dir = os.environ.get("FAVSYNC_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return Path(__file__).resolve().parents[2] / "data"


def ensure_data_dirs(data_dir: Path | None = None) -> Path:
    """Ensure the data and iCloud session directories exist with 0700 permissions."""
    base = data_dir or get_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    session_dir = base / "icloud_session"
    session_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(session_dir, 0o700)
    return base


def get_icloud_cookie_dir(data_dir: Path | None = None) -> Path:
    """Return the iCloud cookie/session directory inside the data directory."""
    base = ensure_data_dirs(data_dir)
    return base / "icloud_session"


def mask_apple_id(apple_id: str | None) -> str | None:
    """Return a lightly masked Apple ID for display in status responses."""
    if not apple_id:
        return None
    if "@" not in apple_id:
        return apple_id[:2] + "***" if len(apple_id) > 2 else "***"
    local, domain = apple_id.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        masked_local = local[:2] + "***" + local[-1]
    return f"{masked_local}@{domain}"


@dataclass
class SyncSettings:
    """User-configurable sync preferences persisted in SQLite."""

    album_name: str = "iPhone Favorites"
    remove_unfavorited_from_album: bool = True
    include_shared_library: bool = False
    include_live_photo_videos: bool = False
    auto_sync_enabled: bool = False
    auto_sync_interval_minutes: int = 60
    selected_icloud_albums: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize settings to a plain dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SyncSettings:
        """Build SyncSettings from a dictionary with type coercion and defaults."""
        interval = raw.get("auto_sync_interval_minutes", 60)
        try:
            interval_int = max(5, int(interval))
        except (TypeError, ValueError):
            interval_int = 60
        raw_albums = raw.get("selected_icloud_albums")
        selected_albums: list[str] = []
        if isinstance(raw_albums, (list, tuple)):
            seen_alb: set[str] = set()
            for entry in raw_albums:
                val = str(entry).strip()
                if val and val not in seen_alb:
                    seen_alb.add(val)
                    selected_albums.append(val)
        return cls(
            album_name=str(raw.get("album_name", "iPhone Favorites")),
            remove_unfavorited_from_album=bool(
                raw.get("remove_unfavorited_from_album", True)
            ),
            include_shared_library=bool(raw.get("include_shared_library", False)),
            include_live_photo_videos=bool(raw.get("include_live_photo_videos", False)),
            auto_sync_enabled=bool(raw.get("auto_sync_enabled", False)),
            auto_sync_interval_minutes=interval_int,
            selected_icloud_albums=selected_albums,
        )


def _atomic_write_private(path: Path, payload: bytes) -> None:
    """Atomically write bytes to path with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class SecretStore:
    """Fernet-encrypted JSON store for iCloud and Google credentials."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = ensure_data_dirs(data_dir)
        self.key_path = self.data_dir / ".secret.key"
        self.secrets_path = self.data_dir / "secrets.enc"
        self._lock = threading.RLock()

    def _get_or_create_fernet(self) -> Fernet:
        if self.key_path.exists():
            os.chmod(self.key_path, 0o600)
            key = self.key_path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            _atomic_write_private(self.key_path, key)
        return Fernet(key)

    def load(self) -> dict[str, Any]:
        """Load and decrypt the secrets dictionary."""
        with self._lock:
            if not self.secrets_path.exists():
                return {}
            os.chmod(self.secrets_path, 0o600)
            token = self.secrets_path.read_bytes()
            if not token:
                return {}
            fernet = self._get_or_create_fernet()
            try:
                plaintext = fernet.decrypt(token)
            except InvalidToken as exc:
                raise RuntimeError(
                    f"Failed to decrypt secrets at {self.secrets_path}. "
                    "Key mismatch or corrupted file."
                ) from exc
            data = json.loads(plaintext.decode("utf-8"))
            if not isinstance(data, dict):
                return {}
            return data

    def save(self, data: dict[str, Any]) -> None:
        """Encrypt and save the full secrets dictionary."""
        with self._lock:
            fernet = self._get_or_create_fernet()
            encoded = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
            encrypted = fernet.encrypt(encoded)
            _atomic_write_private(self.secrets_path, encrypted)

    def update(self, **kwargs: Any) -> dict[str, Any]:
        """Merge provided key/value pairs into the secrets dictionary."""
        with self._lock:
            data = self.load()
            data.update(kwargs)
            self.save(data)
            return data

    def delete(self, *keys: str) -> dict[str, Any]:
        """Remove specified keys from the secrets dictionary."""
        with self._lock:
            data = self.load()
            for key in keys:
                data.pop(key, None)
            self.save(data)
            return data


def hash_password(password: str) -> str:
    """Hash a dashboard login password with PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password cannot be empty.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a password against a stored pbkdf2_sha256 hash."""
    if not password or not encoded:
        return False
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(computed, expected)
