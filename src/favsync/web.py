"""FastAPI local Web Setup & Sync Dashboard (PWA) for favsync."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets as py_secrets
import threading
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from favsync.config import (
    SecretStore,
    SyncSettings,
    ensure_data_dirs,
    get_data_dir,
    get_icloud_cookie_dir,
    hash_password,
    mask_apple_id,
    verify_password,
)
from favsync.db import StateDB
from favsync.firebase_bridge import FirebaseBridge, validate_service_account_json
from favsync.gphotos_client import (
    DEFAULT_REDIRECT_URI,
    GoogleAuthError,
    GoogleOAuthManager,
    is_invalid_grant_error,
    load_google_credentials,
    validate_client_config,
)
from favsync.icloud_client import (
    ICLOUD_LOCK,
    ICloudAuthError,
    ICloudAuthManager,
    ICloudReauthRequiredError,
    ICloudTermsNotAcceptedError,
    discover_user_albums,
)
from favsync.sync_engine import SyncAlreadyRunningError, SyncEngine

STATIC_DIR = Path(__file__).resolve().parent / "static"
COOKIE_MAX_AGE_SECONDS = 30 * 24 * 60 * 60
APP_VERSION = "2026.12.17-3"
NO_CACHE_HEADERS = {"Cache-Control": "no-cache, no-store, must-revalidate"}


class ICloudLoginRequest(BaseModel):
    apple_id: str
    password: str
    china_mainland: bool = False
    accept_terms: bool = False
    save_password: bool = True


class VerifyCodeRequest(BaseModel):
    code: str
    device_index: int = 0


class Send2SARequest(BaseModel):
    device_index: int = 0


class GoogleCompleteOAuthRequest(BaseModel):
    code_or_url: str


class GoogleLogoutRequest(BaseModel):
    clear_client_secret: bool = False


class SettingsUpdateRequest(BaseModel):
    album_name: str = "iPhone Favorites"
    remove_unfavorited_from_album: bool = True
    include_shared_library: bool = False
    include_live_photo_videos: bool = False
    auto_sync_enabled: bool = False
    auto_sync_interval_minutes: int = Field(default=60, ge=5, le=10080)
    selected_icloud_albums: list[str] | None = None


class SyncStartRequest(BaseModel):
    dry_run: bool = False
    limit: int | None = Field(default=None, ge=1)


class ScheduleToggleRequest(BaseModel):
    enabled: bool | None = None


class AuthLoginRequest(BaseModel):
    password: str


class AuthPasswordRequest(BaseModel):
    new_password: str


class FirebaseConfigRequest(BaseModel):
    service_account_json: str
    enabled: bool = True


class AppRuntime:
    """Shared application state for the web server, scheduler, and Firebase relay."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = ensure_data_dirs(data_dir)
        self.secret_store = SecretStore(self.data_dir)
        self.db = StateDB(self.data_dir / "state.db")
        self.db.cleanup_stale_running_runs()
        self.icloud_auth = ICloudAuthManager()
        self.google_oauth = GoogleOAuthManager()
        self.sync_engine = SyncEngine(
            self.db,
            self.secret_store,
            self.data_dir,
            auth_manager=self.icloud_auth,
        )
        self.job_lock = threading.RLock()
        self.job_running = False
        self.job_started_at: str | None = None
        self.job_last_error: str | None = None
        self.job_logs: deque[str] = deque(maxlen=400)
        self.cancel_event = threading.Event()
        self.job_stop_requested = False
        self.job_progress_current = 0
        self.job_progress_total: int | None = None
        self.job_current_item = ""
        self.firebase_bridge = FirebaseBridge(self)

    def append_log(self, line: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with self.job_lock:
            self.job_logs.append(f"[{ts}] {line}")

    def _on_progress_detail(
        self,
        current: int,
        total: int | None,
        current_item: str,
    ) -> None:
        with self.job_lock:
            self.job_progress_current = current
            self.job_progress_total = total
            self.job_current_item = current_item
        self.firebase_bridge.notify()

    def is_icloud_ready(self) -> bool:
        secrets = self.secret_store.load()
        has_id = bool(secrets.get("icloud_apple_id"))
        has_pw = bool(
            secrets.get("icloud_password") or self.icloud_auth.get_runtime_password()
        )
        return has_id and has_pw

    def is_google_ready(self) -> bool:
        secrets = self.secret_store.load()
        if secrets.get("google_auth_error"):
            return False
        return load_google_credentials(self.secret_store) is not None

    def mark_google_reauth_required(self, message: str) -> None:
        self.secret_store.update(google_auth_error=message)
        self.firebase_bridge.notify()

    def clear_google_reauth_required(self) -> None:
        if self.secret_store.load().get("google_auth_error"):
            self.secret_store.delete("google_auth_error")

    def start_google_oauth(self, *, redirect_uri: str | None = None) -> dict[str, Any]:
        secrets = self.secret_store.load()
        client_config = secrets.get("google_client_config")
        if not client_config:
            raise ValueError("Save your Google Cloud client_secret.json first.")
        effective_redirect = (redirect_uri or DEFAULT_REDIRECT_URI).strip() or DEFAULT_REDIRECT_URI
        auth_url, state = self.google_oauth.start_oauth(
            client_config,
            redirect_uri=effective_redirect,
            secret_store=self.secret_store,
        )
        self.firebase_bridge.notify()
        return {
            "auth_url": auth_url,
            "state": state,
            "redirect_uri": effective_redirect,
        }

    def complete_google_oauth(
        self,
        code_or_url: str,
        *,
        expected_state: str | None = None,
    ) -> None:
        secrets = self.secret_store.load()
        client_config = secrets.get("google_client_config")
        if not client_config:
            raise ValueError("Save your Google Cloud client_secret.json first.")
        self.google_oauth.finish_oauth(
            client_config,
            code_or_url,
            expected_state=expected_state,
            secret_store=self.secret_store,
        )
        self.clear_google_reauth_required()
        self.firebase_bridge.notify()

    def refresh_icloud_albums(self) -> dict[str, Any]:
        """Connect to iCloud Photos, fetch user albums, persist to SQLite, and notify relay."""
        if not self.is_icloud_ready():
            raise ICloudAuthError("iCloud is not connected yet. Sign in to iCloud first.")
        if not ICLOUD_LOCK.acquire(timeout=3.0):
            raise SyncAlreadyRunningError(
                "Another iCloud operation or sync is currently running; try again shortly."
            )
        api: Any | None = None
        try:
            settings = self.db.load_sync_settings()
            api = self.icloud_auth.open_authenticated_service(
                self.secret_store,
                cookie_dir=get_icloud_cookie_dir(self.data_dir),
            )
            albums, _ = discover_user_albums(
                api,
                include_shared_library=settings.include_shared_library,
            )
            updated_at = self.db.save_icloud_albums(albums)
            self.firebase_bridge.notify()
            return {"ok": True, "albums": albums, "updated_at": updated_at}
        finally:
            if api is not None:
                try:
                    api.session.close()
                except Exception:
                    pass
            ICLOUD_LOCK.release()

    def request_stop_sync(self) -> bool:
        """Signal any active sync to stop cleanly after the current item."""
        with self.job_lock:
            if not self.job_running:
                return False
            self.cancel_event.set()
            self.job_stop_requested = True
        self.append_log("Stop requested — finishing current item...")
        self.firebase_bridge.notify()
        return True

    def trigger_sync(
        self,
        *,
        dry_run: bool = False,
        limit: int | None = None,
    ) -> None:
        with self.job_lock:
            if self.job_running:
                raise SyncAlreadyRunningError("A sync is already running.")
            if self.icloud_auth.pending_state() is not None:
                raise ICloudReauthRequiredError(
                    "iCloud is awaiting your 2FA verification code. Enter the code first."
                )
            if not self.is_icloud_ready():
                raise ICloudReauthRequiredError(
                    "iCloud is not connected. Sign in with your Apple ID first."
                )
            if not dry_run and not self.is_google_ready():
                google_err = self.secret_store.load().get("google_auth_error")
                if google_err:
                    raise GoogleAuthError(str(google_err))
                raise GoogleAuthError(
                    "Google Photos is not authorized yet. Connect Google Photos first."
                )
            self.job_running = True
            self.job_started_at = datetime.now(timezone.utc).isoformat()
            self.job_last_error = None
            self.job_logs.clear()
            self.cancel_event.clear()
            self.job_stop_requested = False
            self.job_progress_current = 0
            self.job_progress_total = None
            self.job_current_item = ""

        self.firebase_bridge.notify()

        def worker() -> None:
            try:
                self.sync_engine.run_sync(
                    dry_run=dry_run,
                    limit=limit,
                    progress_cb=self.append_log,
                    progress_detail_cb=self._on_progress_detail,
                    cancel_event=self.cancel_event,
                )
                if not dry_run:
                    self.clear_google_reauth_required()
            except Exception as exc:
                if isinstance(exc, GoogleAuthError) or is_invalid_grant_error(exc):
                    msg = (
                        str(exc)
                        if isinstance(exc, GoogleAuthError)
                        else "Google Photos authorization has expired or been revoked. Reconnect Google Photos to resume syncing."
                    )
                    self.mark_google_reauth_required(msg)
                    with self.job_lock:
                        self.job_last_error = msg
                    self.append_log(f"Sync failed: {msg}")
                else:
                    with self.job_lock:
                        self.job_last_error = str(exc)
                    self.append_log(f"Sync failed: {exc}")
            finally:
                with self.job_lock:
                    self.job_running = False
                    self.job_stop_requested = False
                    self.job_current_item = ""
                self.firebase_bridge.notify()

        thread = threading.Thread(target=worker, daemon=True, name="favsync-worker")
        thread.start()

    def build_status(self) -> dict[str, Any]:
        secrets = self.secret_store.load()
        apple_id = secrets.get("icloud_apple_id")
        password_saved = bool(secrets.get("icloud_password"))
        has_runtime_pw = bool(self.icloud_auth.get_runtime_password())
        pending_state = self.icloud_auth.pending_state()
        has_credentials = bool(apple_id and (password_saved or has_runtime_pw))
        reauth_required = bool(
            self.icloud_auth.reauth_required()
            or pending_state in ("2fa_required", "2sa_required")
        )

        google_creds = load_google_credentials(self.secret_store)
        google_client_configured = bool(secrets.get("google_client_config"))
        google_pending = secrets.get("google_oauth_pending")
        google_oauth_pending = bool(google_pending)
        google_auth_error = secrets.get("google_auth_error")
        google_reauth_required = bool(google_auth_error)

        settings = self.db.load_sync_settings()
        icloud_albums, icloud_albums_updated_at = self.db.load_icloud_albums()
        counts = self.db.count_assets()
        recent_runs = self.db.list_recent_runs(limit=15)
        recent_assets = self.db.list_recent_assets(limit=100)

        next_auto_sync_at: str | None = None
        if settings.auto_sync_enabled:
            if recent_runs:
                ref_ts = recent_runs[0].get("finished_at") or recent_runs[0].get("started_at")
                if ref_ts:
                    try:
                        next_dt = datetime.fromisoformat(ref_ts) + timedelta(
                            minutes=settings.auto_sync_interval_minutes
                        )
                        next_auto_sync_at = next_dt.isoformat()
                    except ValueError:
                        next_auto_sync_at = datetime.now(timezone.utc).isoformat()
            else:
                next_auto_sync_at = datetime.now(timezone.utc).isoformat()

        with self.job_lock:
            sync_job = {
                "running": self.job_running,
                "started_at": self.job_started_at,
                "last_error": self.job_last_error,
                "logs": list(self.job_logs),
                "progress_current": self.job_progress_current,
                "progress_total": self.job_progress_total,
                "current_item": self.job_current_item,
                "stop_requested": self.job_stop_requested,
                "next_auto_sync_at": next_auto_sync_at,
            }

        return {
            "app_version": APP_VERSION,
            "icloud": {
                "connected": bool(has_credentials and not reauth_required),
                "has_saved_credentials": has_credentials,
                "reauth_required": reauth_required,
                "auth_error": self.icloud_auth.auth_error(),
                "pending_state": pending_state,
                "pending_devices": self.icloud_auth.pending_devices(),
                "apple_id_masked": mask_apple_id(apple_id),
                "password_saved": password_saved,
                "china_mainland": bool(secrets.get("icloud_china_mainland", False)),
                "accept_terms": bool(secrets.get("icloud_accept_terms", False)),
            },
            "google": {
                "connected": google_creds is not None and not google_reauth_required,
                "client_configured": google_client_configured,
                "oauth_pending": google_oauth_pending,
                "reauth_required": google_reauth_required,
                "auth_error": google_auth_error,
                "auth_url": (
                    google_pending.get("auth_url")
                    if isinstance(google_pending, dict)
                    else None
                ),
                "redirect_uri": (
                    google_pending.get("redirect_uri")
                    if isinstance(google_pending, dict)
                    else None
                ),
            },
            "settings": settings.to_dict(),
            "icloud_albums": icloud_albums,
            "icloud_albums_updated_at": icloud_albums_updated_at,
            "counts": counts,
            "sync_job": sync_job,
            "recent_runs": recent_runs,
            "recent_assets": recent_assets,
            "firebase": self.firebase_bridge.bridge_status(),
        }


def _resolve_redirect_uri(request: Request) -> str:
    host = request.url.hostname or "localhost"
    port = request.url.port or 8765
    if host in ("localhost", "127.0.0.1"):
        return f"http://localhost:{port}/api/google/oauth/callback"
    return DEFAULT_REDIRECT_URI


def _compute_session_cookie_value(
    runtime: AppRuntime,
    effective_token: str | None,
    *,
    create_secret_if_missing: bool = False,
) -> str | None:
    secrets = runtime.secret_store.load()
    pw_hash = secrets.get("dashboard_password_hash")
    secret_material = pw_hash or effective_token
    if not secret_material:
        return None
    session_key = secrets.get("dashboard_session_secret")
    if not session_key:
        if not create_secret_if_missing:
            return None
        session_key = py_secrets.token_hex(32)
        runtime.secret_store.update(dashboard_session_secret=session_key)
    return hmac.new(
        str(session_key).encode("utf-8"),
        str(secret_material).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _is_authenticated_request(
    request: Request,
    runtime: AppRuntime,
    effective_token: str | None,
) -> tuple[bool, bool, bool]:
    """Return (authenticated, auth_required, password_configured)."""
    secrets = runtime.secret_store.load()
    pw_hash = secrets.get("dashboard_password_hash")
    password_configured = bool(pw_hash)
    auth_required = bool(effective_token or pw_hash)
    if not auth_required:
        return True, False, False

    if effective_token:
        cookie_token = request.cookies.get("favsync_token") or ""
        header_token = request.headers.get("X-Access-Token") or ""
        auth_header = request.headers.get("Authorization") or ""
        bearer_token = (
            auth_header[7:].strip()
            if auth_header.lower().startswith("bearer ")
            else ""
        )
        if any(
            cand and hmac.compare_digest(cand, effective_token)
            for cand in (cookie_token, header_token, bearer_token)
        ):
            return True, True, password_configured

    session_cookie = request.cookies.get("favsync_session") or ""
    if session_cookie:
        expected = _compute_session_cookie_value(
            runtime, effective_token, create_secret_if_missing=False
        )
        if expected and hmac.compare_digest(session_cookie, expected):
            return True, True, password_configured

    return False, True, password_configured


def create_app(
    data_dir: Path | None = None,
    access_token: str | None = None,
) -> FastAPI:
    """Create the FastAPI application with lifespan-managed DB, scheduler, and Firebase relay."""
    resolved_data_dir = data_dir or get_data_dir()
    effective_token = (
        access_token
        if access_token is not None
        else os.environ.get("FAVSYNC_ACCESS_TOKEN", "")
    ).strip() or None
    runtime = AppRuntime(resolved_data_dir)
    stop_event = threading.Event()

    def scheduler_loop() -> None:
        while not stop_event.wait(30.0):
            try:
                settings = runtime.db.load_sync_settings()
                if not settings.auto_sync_enabled:
                    continue
                if (
                    runtime.icloud_auth.pending_state() is not None
                    or runtime.icloud_auth.reauth_required()
                ):
                    continue
                if not runtime.is_icloud_ready() or not runtime.is_google_ready():
                    continue
                with runtime.job_lock:
                    if runtime.job_running:
                        continue
                last_run = runtime.db.get_last_run()
                should_run = False
                if last_run is None:
                    should_run = True
                else:
                    ref_ts = last_run.get("finished_at") or last_run.get("started_at")
                    if ref_ts:
                        last_dt = datetime.fromisoformat(ref_ts)
                        elapsed_min = (
                            datetime.now(timezone.utc) - last_dt
                        ).total_seconds() / 60.0
                        if elapsed_min >= settings.auto_sync_interval_minutes:
                            should_run = True
                if should_run:
                    runtime.append_log("Auto-sync schedule triggered.")
                    runtime.trigger_sync(dry_run=False)
            except Exception:
                pass

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        sched = threading.Thread(
            target=scheduler_loop,
            daemon=True,
            name="favsync-scheduler",
        )
        sched.start()
        runtime.firebase_bridge.start()
        try:
            yield
        finally:
            stop_event.set()
            runtime.firebase_bridge.stop()
            runtime.db.close()

    app = FastAPI(title="favsync — iCloud Favorites to Google Photos", lifespan=lifespan)
    app.state.runtime = runtime

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next: Any) -> Any:
        path = request.url.path or "/"
        query_token = request.query_params.get("token") or ""
        if (
            effective_token
            and request.method == "GET"
            and query_token
            and hmac.compare_digest(query_token, effective_token)
        ):
            resp = RedirectResponse(url=path, status_code=302)
            resp.set_cookie(
                key="favsync_token",
                value=effective_token,
                httponly=True,
                samesite="lax",
                max_age=COOKIE_MAX_AGE_SECONDS,
            )
            return resp

        if path in (
            "/",
            "/manifest.webmanifest",
            "/icon.svg",
            "/apple-touch-icon.png",
            "/icon-192.png",
            "/icon-512.png",
            "/favicon-32.png",
            "/api/auth/check",
            "/api/auth/login",
            "/api/auth/logout",
        ):
            return await call_next(request)

        authed, auth_required, _pw_configured = _is_authenticated_request(
            request, runtime, effective_token
        )
        if not auth_required or authed:
            return await call_next(request)

        return JSONResponse(
            {"detail": "Unauthorized: sign in or provide a valid access token."},
            status_code=401,
        )

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        return HTMLResponse(
            html_path.read_text(encoding="utf-8"),
            headers=NO_CACHE_HEADERS,
        )

    @app.get("/manifest.webmanifest")
    def manifest() -> FileResponse:
        return FileResponse(
            STATIC_DIR / "manifest.webmanifest",
            media_type="application/manifest+json",
            headers=NO_CACHE_HEADERS,
        )

    @app.get("/icon.svg")
    def icon_svg() -> FileResponse:
        return FileResponse(STATIC_DIR / "icon.svg", media_type="image/svg+xml")

    @app.get("/apple-touch-icon.png")
    def apple_touch_icon() -> FileResponse:
        return FileResponse(STATIC_DIR / "apple-touch-icon.png", media_type="image/png")

    @app.get("/icon-192.png")
    def icon_192() -> FileResponse:
        return FileResponse(STATIC_DIR / "icon-192.png", media_type="image/png")

    @app.get("/icon-512.png")
    def icon_512() -> FileResponse:
        return FileResponse(STATIC_DIR / "icon-512.png", media_type="image/png")

    @app.get("/favicon-32.png")
    def favicon_32() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon-32.png", media_type="image/png")

    @app.get("/api/auth/check")
    def auth_check(request: Request) -> JSONResponse:
        authed, auth_required, password_configured = _is_authenticated_request(
            request, runtime, effective_token
        )
        return JSONResponse(
            {
                "authenticated": authed,
                "auth_required": auth_required,
                "password_configured": password_configured,
            }
        )

    @app.post("/api/auth/login")
    def auth_login(payload: AuthLoginRequest) -> JSONResponse:
        secrets = runtime.secret_store.load()
        pw_hash = secrets.get("dashboard_password_hash")
        valid = False
        if pw_hash and verify_password(payload.password, pw_hash):
            valid = True
        elif effective_token and hmac.compare_digest(payload.password, effective_token):
            valid = True

        if not valid:
            raise HTTPException(status_code=401, detail="Invalid dashboard password.")

        session_val = _compute_session_cookie_value(
            runtime, effective_token, create_secret_if_missing=True
        )
        resp = JSONResponse({"ok": True})
        if session_val:
            resp.set_cookie(
                key="favsync_session",
                value=session_val,
                httponly=True,
                samesite="lax",
                max_age=COOKIE_MAX_AGE_SECONDS,
            )
        return resp

    @app.post("/api/auth/logout")
    def auth_logout() -> JSONResponse:
        resp = JSONResponse({"ok": True})
        resp.delete_cookie("favsync_session")
        resp.delete_cookie("favsync_token")
        return resp

    @app.post("/api/auth/password")
    def auth_set_password(payload: AuthPasswordRequest) -> JSONResponse:
        cleaned = payload.new_password.strip()
        if not cleaned:
            runtime.secret_store.delete("dashboard_password_hash")
            resp = JSONResponse({"ok": True, "password_configured": False})
            resp.delete_cookie("favsync_session")
            return resp

        if len(cleaned) < 6:
            raise HTTPException(
                status_code=400,
                detail="Password must be at least 6 characters.",
            )
        pw_hash = hash_password(cleaned)
        runtime.secret_store.update(dashboard_password_hash=pw_hash)
        session_val = _compute_session_cookie_value(
            runtime, effective_token, create_secret_if_missing=True
        )
        resp = JSONResponse({"ok": True, "password_configured": True})
        if session_val:
            resp.set_cookie(
                key="favsync_session",
                value=session_val,
                httponly=True,
                samesite="lax",
                max_age=COOKIE_MAX_AGE_SECONDS,
            )
        return resp

    @app.get("/api/status")
    def get_status() -> JSONResponse:
        return JSONResponse(runtime.build_status())

    @app.get("/api/assets")
    def get_assets(
        q: str = Query(default=""),
        status: str = Query(default="all"),
        item_type: str = Query(default="all"),
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        if status == "errors":
            res = runtime.db.list_sync_errors(limit=limit, search=q, offset=offset)
            res["status"] = "errors"
            return JSONResponse(res)
        res = runtime.db.query_assets(
            search=q,
            status_filter=status,
            item_type=item_type,
            limit=limit,
            offset=offset,
        )
        res["status"] = status
        return JSONResponse(res)

    @app.post("/api/errors/clear")
    def clear_errors() -> JSONResponse:
        cleared = runtime.db.clear_sync_errors()
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True, "cleared": cleared})

    # --- iCloud Endpoints ---

    @app.post("/api/icloud/login")
    def icloud_login(payload: ICloudLoginRequest) -> JSONResponse:
        try:
            res = runtime.icloud_auth.start_login(
                runtime.secret_store,
                apple_id=payload.apple_id,
                password=payload.password,
                cookie_dir=get_icloud_cookie_dir(runtime.data_dir),
                china_mainland=payload.china_mainland,
                accept_terms=payload.accept_terms,
                save_password=payload.save_password,
            )
            runtime.firebase_bridge.notify()
            return JSONResponse(res)
        except ICloudTermsNotAcceptedError as exc:
            runtime.firebase_bridge.notify()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ICloudAuthError as exc:
            runtime.firebase_bridge.notify()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/icloud/request-2fa")
    def icloud_request_2fa() -> JSONResponse:
        try:
            res = runtime.icloud_auth.request_2fa_renewal(
                runtime.secret_store,
                cookie_dir=get_icloud_cookie_dir(runtime.data_dir),
            )
            runtime.firebase_bridge.notify()
            return JSONResponse(res)
        except ICloudReauthRequiredError as exc:
            runtime.firebase_bridge.notify()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ICloudAuthError as exc:
            runtime.firebase_bridge.notify()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/icloud/verify-2fa")
    def icloud_verify_2fa(payload: VerifyCodeRequest) -> JSONResponse:
        try:
            res = runtime.icloud_auth.verify_2fa(runtime.secret_store, payload.code)
            runtime.firebase_bridge.notify()
            return JSONResponse(res)
        except ICloudReauthRequiredError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ICloudAuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/icloud/send-2sa")
    def icloud_send_2sa(payload: Send2SARequest) -> JSONResponse:
        try:
            return JSONResponse(runtime.icloud_auth.send_2sa_code(payload.device_index))
        except ICloudAuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/icloud/verify-2sa")
    def icloud_verify_2sa(payload: VerifyCodeRequest) -> JSONResponse:
        try:
            res = runtime.icloud_auth.verify_2sa(
                runtime.secret_store,
                payload.code,
                device_index=payload.device_index,
            )
            runtime.firebase_bridge.notify()
            return JSONResponse(res)
        except ICloudAuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/icloud/logout")
    def icloud_logout() -> JSONResponse:
        runtime.icloud_auth.logout(
            runtime.secret_store,
            cookie_dir=get_icloud_cookie_dir(runtime.data_dir),
        )
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True})

    @app.post("/api/icloud/albums/refresh")
    def icloud_refresh_albums() -> JSONResponse:
        try:
            res = runtime.refresh_icloud_albums()
            return JSONResponse(res)
        except SyncAlreadyRunningError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ICloudReauthRequiredError as exc:
            runtime.firebase_bridge.notify()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ICloudAuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Google Photos Endpoints ---

    @app.post("/api/google/client-secret")
    async def google_save_client_secret(request: Request) -> JSONResponse:
        content_type = (request.headers.get("content-type") or "").lower()
        raw_text = ""
        if "multipart/form-data" in content_type:
            form = await request.form()
            uploaded = form.get("file")
            if uploaded is not None and hasattr(uploaded, "read"):
                raw_bytes = await uploaded.read()
                raw_text = raw_bytes.decode("utf-8")
            elif "client_secret_json" in form:
                raw_text = str(form["client_secret_json"])
        else:
            try:
                body = await request.json()
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid request body: {exc}") from exc
            if isinstance(body, dict) and "client_secret_json" in body:
                raw_val = body["client_secret_json"]
                raw_text = raw_val if isinstance(raw_val, str) else ""
            elif isinstance(body, dict):
                try:
                    config = validate_client_config(body)
                    runtime.secret_store.update(google_client_config=config)
                    return JSONResponse({"ok": True})
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            config = validate_client_config(raw_text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        runtime.secret_store.update(google_client_config=config)
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True})

    @app.post("/api/google/oauth/start")
    def google_oauth_start(request: Request) -> JSONResponse:
        redirect_uri = _resolve_redirect_uri(request)
        try:
            res = runtime.start_google_oauth(redirect_uri=redirect_uri)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(res)

    @app.get("/api/google/oauth/callback")
    def google_oauth_callback(
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
    ) -> RedirectResponse:
        if error:
            return RedirectResponse(url=f"/?google_error={quote(error)}")
        if not code:
            return RedirectResponse(
                url=f"/?google_error={quote('Missing authorization code in callback.')}"
            )
        try:
            runtime.complete_google_oauth(code, expected_state=state)
        except Exception as exc:
            return RedirectResponse(url=f"/?google_error={quote(str(exc))}")
        return RedirectResponse(url="/?google=connected")

    @app.post("/api/google/oauth/complete")
    def google_oauth_complete(payload: GoogleCompleteOAuthRequest) -> JSONResponse:
        try:
            runtime.complete_google_oauth(payload.code_or_url)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse({"ok": True})

    @app.post("/api/google/logout")
    def google_logout(payload: GoogleLogoutRequest | None = None) -> JSONResponse:
        keys = ["google_token", "google_oauth_pending", "google_auth_error"]
        if payload and payload.clear_client_secret:
            keys.append("google_client_config")
        runtime.secret_store.delete(*keys)
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True})

    # --- Settings, Sync & Firebase Relay Endpoints ---

    @app.post("/api/settings")
    def update_settings(payload: SettingsUpdateRequest) -> JSONResponse:
        existing = runtime.db.load_sync_settings()
        selected_albums = (
            existing.selected_icloud_albums
            if payload.selected_icloud_albums is None
            else SyncSettings.from_dict(
                {"selected_icloud_albums": payload.selected_icloud_albums}
            ).selected_icloud_albums
        )
        settings = SyncSettings(
            album_name=payload.album_name.strip(),
            remove_unfavorited_from_album=payload.remove_unfavorited_from_album,
            include_shared_library=payload.include_shared_library,
            include_live_photo_videos=payload.include_live_photo_videos,
            auto_sync_enabled=payload.auto_sync_enabled,
            auto_sync_interval_minutes=payload.auto_sync_interval_minutes,
            selected_icloud_albums=selected_albums,
        )
        runtime.db.save_sync_settings(settings)
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True, "settings": settings.to_dict()})

    @app.post("/api/schedule/toggle")
    def toggle_schedule(payload: ScheduleToggleRequest | None = None) -> JSONResponse:
        settings = runtime.db.load_sync_settings()
        new_enabled = (
            payload.enabled
            if payload is not None and payload.enabled is not None
            else not settings.auto_sync_enabled
        )
        settings.auto_sync_enabled = new_enabled
        runtime.db.save_sync_settings(settings)
        runtime.firebase_bridge.notify()
        return JSONResponse({"ok": True, "settings": settings.to_dict()})

    @app.post("/api/sync/start")
    def start_sync(payload: SyncStartRequest) -> JSONResponse:
        try:
            runtime.trigger_sync(dry_run=payload.dry_run, limit=payload.limit)
        except SyncAlreadyRunningError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ICloudReauthRequiredError, GoogleAuthError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse({"started": True, "dry_run": payload.dry_run})

    @app.post("/api/sync/stop")
    def stop_sync() -> JSONResponse:
        stopped = runtime.request_stop_sync()
        return JSONResponse({"ok": True, "stopping": stopped})

    @app.post("/api/firebase/config")
    def save_firebase_config(payload: FirebaseConfigRequest) -> JSONResponse:
        try:
            sa_info = validate_service_account_json(payload.service_account_json)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        runtime.secret_store.update(
            firebase_service_account=sa_info,
            firebase_enabled=bool(payload.enabled),
        )
        runtime.firebase_bridge.reload()
        return JSONResponse(
            {
                "ok": True,
                "firebase": runtime.firebase_bridge.bridge_status(),
            }
        )

    @app.post("/api/firebase/disconnect")
    def disconnect_firebase() -> JSONResponse:
        runtime.secret_store.delete("firebase_service_account", "firebase_enabled")
        runtime.firebase_bridge.reload()
        return JSONResponse({"ok": True})

    return app
