"""Command-line interface for favsync."""

from __future__ import annotations

import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import click
import uvicorn

from favsync.config import (
    SecretStore,
    ensure_data_dirs,
    get_data_dir,
    get_icloud_cookie_dir,
    mask_apple_id,
)
from favsync.db import StateDB
from favsync.gphotos_client import (
    GoogleOAuthManager,
    load_google_credentials,
    validate_client_config,
)
from favsync.icloud_client import (
    ICloudAuthError,
    ICloudAuthManager,
    get_favorites_album,
)
from favsync.sync_engine import SyncEngine


def _init_runtime(data_dir: Path | None = None) -> tuple[Path, SecretStore, StateDB]:
    resolved = ensure_data_dirs(data_dir or get_data_dir())
    return resolved, SecretStore(resolved), StateDB(resolved / "state.db")


@click.group()
def main() -> None:
    """Sync your iCloud Photos Favorites to Google Photos (ignoring non-favorites)."""


@main.command()
def status() -> None:
    """Show iCloud and Google Photos connection status, settings, and last sync summary."""
    data_dir, secret_store, db = _init_runtime()
    try:
        secrets = secret_store.load()
        apple_id = secrets.get("icloud_apple_id")
        has_pw = bool(secrets.get("icloud_password"))
        google_creds = load_google_credentials(secret_store)
        has_client_cfg = bool(secrets.get("google_client_config"))
        settings = db.load_sync_settings()
        counts = db.count_assets()
        last_run = db.get_last_run()

        click.echo(f"Data directory : {data_dir}")
        if apple_id:
            pw_note = "password saved" if has_pw else "session cookie only"
            click.echo(f"iCloud         : Connected ({mask_apple_id(apple_id)}, {pw_note})")
        else:
            click.echo("iCloud         : Disconnected")

        if google_creds is not None:
            click.echo("Google Photos  : Connected")
        elif has_client_cfg:
            click.echo("Google Photos  : Client secret saved (needs OAuth authorization)")
        else:
            click.echo("Google Photos  : Disconnected")

        click.echo(
            f"Target Album   : {settings.album_name or '<disabled (library only)>'}"
        )
        click.echo(
            f"Synced Assets  : {counts['active_favorites']} active favorites "
            f"({counts['total_synced']} total synced, {counts['in_album']} in album)"
        )
        if last_run:
            click.echo(
                f"Last Sync      : [{last_run['status']}] {last_run['started_at']} — "
                f"{last_run.get('summary') or ''}"
            )
        else:
            click.echo("Last Sync      : Never run")
    finally:
        db.close()


@main.command("icloud-login")
@click.option("--apple-id", prompt=True, help="Apple ID email address.")
@click.option("--china-mainland", is_flag=True, help="Use China mainland iCloud endpoints.")
@click.option(
    "--accept-terms",
    is_flag=True,
    help="Accept updated iCloud Terms of Service if prompted.",
)
@click.option(
    "--no-save-password",
    is_flag=True,
    help="Do not persist encrypted password locally (session cookies still saved).",
)
def icloud_login(
    apple_id: str,
    china_mainland: bool,
    accept_terms: bool,
    no_save_password: bool,
) -> None:
    """Sign in to iCloud Photos, complete 2FA/2SA, and verify Favorites access."""
    data_dir, secret_store, db = _init_runtime()
    try:
        password = click.prompt("iCloud password", hide_input=True)
        auth = ICloudAuthManager()
        cookie_dir = get_icloud_cookie_dir(data_dir)
        res = auth.start_login(
            secret_store,
            apple_id=apple_id,
            password=password,
            cookie_dir=cookie_dir,
            china_mainland=china_mainland,
            accept_terms=accept_terms,
            save_password=not no_save_password,
        )

        if res["status"] == "security_key_unsupported":
            raise click.ClickException(res["message"])

        while res["status"] == "2fa_required":
            click.echo(res["message"])
            code = click.prompt("Enter 6-digit 2FA code")
            res = auth.verify_2fa(secret_store, code)
            if res["status"] == "authenticated":
                break
            click.echo(res["message"], err=True)

        if res["status"] == "2sa_required":
            devices = res.get("devices") or []
            for dev in devices:
                click.echo(f"  [{dev['index']}] {dev['label']}")
            dev_idx = click.prompt("Select trusted device index", type=int, default=0)
            auth.send_2sa_code(dev_idx)
            while res["status"] == "2sa_required":
                code = click.prompt("Enter verification code")
                res = auth.verify_2sa(secret_store, code, device_index=dev_idx)
                if res["status"] == "authenticated":
                    break
                click.echo(res["message"], err=True)

        click.echo("Authenticated with iCloud. Verifying Favorites album access...")
        api = auth.open_authenticated_service(
            secret_store,
            cookie_dir=cookie_dir,
            runtime_password=password,
        )
        try:
            fav_album, _ = get_favorites_album(api)
            first = next(iter(fav_album), None)
            if first is not None:
                click.echo(f"Verified 'Favorites' album access (sample item: {first.filename}).")
            else:
                click.echo("Verified 'Favorites' album access (album is currently empty).")
        finally:
            try:
                api.session.close()
            except Exception:
                pass
    except ICloudAuthError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        db.close()


@main.command("google-login")
@click.option(
    "--client-secret",
    "client_secret_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Path to Google Cloud OAuth client_secret.json.",
)
@click.option(
    "--port",
    default=8765,
    show_default=True,
    type=int,
    help="Localhost port for OAuth redirect URI.",
)
def google_login(client_secret_path: Path, port: int) -> None:
    """Authorize Google Photos using a Google Cloud OAuth client_secret.json."""
    _data_dir, secret_store, db = _init_runtime()
    try:
        raw_json = client_secret_path.read_text(encoding="utf-8")
        try:
            config = validate_client_config(raw_json)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

        secret_store.update(google_client_config=config)
        redirect_uri = f"http://localhost:{port}/api/google/oauth/callback"
        oauth = GoogleOAuthManager()
        auth_url, expected_state = oauth.start_oauth(
            config,
            redirect_uri=redirect_uri,
            secret_store=secret_store,
        )

        result_queue: queue.Queue[str] = queue.Queue(maxsize=1)
        server: ThreadingHTTPServer | None = None

        class CallbackHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path != "/api/google/oauth/callback":
                    self.send_response(404)
                    self.end_headers()
                    return
                params = parse_qs(parsed.query)
                if "error" in params:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"Google authorization failed. Check terminal.")
                    return
                if "code" in params:
                    full_url = f"http://localhost:{port}{self.path}"
                    try:
                        result_queue.put_nowait(full_url)
                    except queue.Full:
                        pass
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body><h2>Google Photos authorized!</h2>"
                        b"<p>You can close this tab and return to your terminal.</p></body></html>"
                    )

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), CallbackHandler)
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
        except OSError:
            server = None

        click.echo("\nOpen this URL in your browser to authorize Google Photos:\n")
        click.echo(f"  {auth_url}\n")
        if server is not None:
            click.echo(
                "Waiting for local callback OR paste the final http://localhost:... redirect URL (or code) below and press Enter:"
            )
        else:
            click.echo(
                f"Port {port} is already in use. Paste the final redirect URL (or authorization code) below and press Enter:"
            )

        def read_stdin() -> None:
            try:
                line = sys.stdin.readline()
            except Exception:
                return
            if line and line.strip():
                try:
                    result_queue.put_nowait(line.strip())
                except queue.Full:
                    pass

        if sys.stdin and not sys.stdin.closed:
            stdin_thread = threading.Thread(target=read_stdin, daemon=True)
            stdin_thread.start()

        code_or_url = result_queue.get()
        if server is not None:
            server.shutdown()
            server.server_close()

        oauth.finish_oauth(
            config,
            code_or_url,
            expected_state=expected_state,
            secret_store=secret_store,
        )
        click.echo("Google Photos authorized and credentials encrypted locally.")
    except Exception as exc:
        if isinstance(exc, click.ClickException):
            raise
        raise click.ClickException(str(exc)) from exc
    finally:
        db.close()


@main.command()
@click.option("--dry-run", is_flag=True, help="Preview favorites without uploading.")
@click.option("--limit", type=int, default=None, help="Process at most N favorite items.")
@click.option("--album", "album_name", default=None, help="Override target Google Photos album.")
@click.option("--no-album", is_flag=True, help="Upload to library without adding to an album.")
def run(
    dry_run: bool,
    limit: int | None,
    album_name: str | None,
    no_album: bool,
) -> None:
    """Run an iCloud Favorites -> Google Photos sync now."""
    data_dir, secret_store, db = _init_runtime()
    try:
        override = "" if no_album else album_name
        engine = SyncEngine(db, secret_store, data_dir)
        engine.run_sync(
            dry_run=dry_run,
            limit=limit,
            album_name_override=override,
            progress_cb=click.echo,
        )
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        db.close()


@main.command()
@click.option(
    "--interval",
    default=60,
    show_default=True,
    type=int,
    help="Minutes between sync runs.",
)
def watch(interval: int) -> None:
    """Continuously sync iCloud Favorites every INTERVAL minutes."""
    if interval < 1:
        raise click.ClickException("--interval must be at least 1 minute.")
    data_dir, secret_store, db = _init_runtime()
    engine = SyncEngine(db, secret_store, data_dir)
    click.echo(f"Starting watch loop (syncing every {interval} minute(s)). Press Ctrl+C to stop.")
    try:
        while True:
            try:
                engine.run_sync(progress_cb=click.echo)
            except Exception as exc:
                click.echo(f"Watch sync error: {exc}", err=True)
            click.echo(f"Sleeping {interval} minute(s) until next sync...")
            time.sleep(interval * 60)
    except KeyboardInterrupt:
        click.echo("\nWatch stopped.")
    finally:
        db.close()


@main.command()
@click.option("--host", default="0.0.0.0", show_default=True, help="Bind host.")
@click.option("--port", default=8765, show_default=True, type=int, help="Bind port.")
@click.option(
    "--access-token",
    default=None,
    envvar="FAVSYNC_ACCESS_TOKEN",
    help="Require a secret token (?token=...) to access the web UI.",
)
def web(host: str, port: int, access_token: str | None) -> None:
    """Launch the local Web Setup & Sync Dashboard."""
    from favsync.web import create_app

    app = create_app(get_data_dir(), access_token=access_token)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
