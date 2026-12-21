"""Local-first web application. Configuration changes remain operator-controlled."""
from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path
from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBasic
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .monitor import Monitor, load_monitor_config

WEB = Path(__file__).parent / "web"


def prom_escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def prometheus(overview):
    lines = [
        "# HELP certguard_target_status Current check status (one-hot).",
        "# TYPE certguard_target_status gauge",
    ]
    for r in overview["results"]:
        for status in ("ok", "warning", "critical", "error", "pending"):
            lines.append(f'certguard_target_status{{target="{prom_escape(r["name"])}",status="{status}"}} {int(r["status"] == status)}')
    lines.extend(["# HELP certguard_certificate_days_remaining Days until reported certificate expiry.",
                  "# TYPE certguard_certificate_days_remaining gauge"])
    for r in overview["results"]:
        if r.get("remaining_days") is not None:
            lines.append(f'certguard_certificate_days_remaining{{target="{prom_escape(r["name"])}"}} {r["remaining_days"]}')
    lines.extend(["# HELP certguard_last_check_timestamp_seconds Time of last recorded check.",
                  "# TYPE certguard_last_check_timestamp_seconds gauge"])
    for r in overview["results"]:
        if r.get("checked_at"):
            try:
                timestamp = datetime.fromisoformat(r["checked_at"]).timestamp()
            except ValueError:
                continue
            lines.append(f'certguard_last_check_timestamp_seconds{{target="{prom_escape(r["name"])}"}} {timestamp}')
    lines.extend(["# HELP certguard_alerts_pending Notifications waiting for delivery.", "# TYPE certguard_alerts_pending gauge",
                  f'certguard_alerts_pending {overview["delivery"]["pending"]}'])
    return "\n".join(lines) + "\n"


def create_app(monitor: Monitor, password: str | None = None, *, start_monitor=True, local_only=True):
    @asynccontextmanager
    async def lifespan(app):
        if start_monitor:
            monitor.start()
        yield
        if start_monitor:
            monitor.close()

    app = FastAPI(title="CertGuard", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    if local_only:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])
    security = HTTPBasic(auto_error=False)

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if password:
            try:
                credentials = await security(request)
            except HTTPException:
                credentials = None
            if not credentials or not (hmac.compare_digest(credentials.username.encode(), b"certguard")
                and hmac.compare_digest(credentials.password.encode(), password.encode())):
                return PlainTextResponse("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="CertGuard"'})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        return response

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(WEB / "index.html")

    @app.get("/api/overview")
    def overview():
        return {"version": __version__, **monitor.overview()}

    @app.get("/api/history")
    def history(target: str, limit: int = 60):
        if target not in {x.label for x in monitor.config.scan.targets}:
            raise HTTPException(404, "Unknown target")
        if not 1 <= limit <= 200:
            raise HTTPException(400, "Limit must be 1–200")
        return monitor.store.history(target, limit)

    @app.get("/api/alerts")
    def alerts():
        return monitor.store.alerts()

    @app.post("/api/scan", status_code=202)
    def scan(request: Request):
        # Custom header blocks cross-origin HTML form and simple fetch requests.
        if request.headers.get("X-CertGuard-Request") != "1":
            raise HTTPException(403, "Missing request header")
        monitor.trigger.set()
        return {"queued": True}

    @app.get("/metrics")
    def metrics():
        return PlainTextResponse(prometheus(monitor.overview()), media_type="text/plain; version=0.0.4")

    @app.get("/healthz")
    def health():
        alive = bool(monitor.thread and monitor.thread.is_alive())
        return {"status": "ok" if alive else "stopped", "monitor_alive": alive}

    app.mount("/assets", StaticFiles(directory=WEB), name="assets")
    return app


def serve(config_path: Path, host: str, port: int):
    import uvicorn
    local = host in ("127.0.0.1", "localhost", "::1")
    password = os.environ.get("CERTGUARD_DASHBOARD_PASSWORD")
    password_file = os.environ.get("CERTGUARD_DASHBOARD_PASSWORD_FILE")
    if password_file:
        if password:
            raise ValueError("Set only one of dashboard password or password file")
        password = Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
    if not local and (not password or len(password) < 16):
        raise ValueError("Non-loopback binding requires CERTGUARD_DASHBOARD_PASSWORD (at least 16 characters); use HTTPS reverse proxy")
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    monitor = Monitor(load_monitor_config(config_path))
    uvicorn.run(create_app(monitor, password, local_only=local), host=host, port=port, workers=1)
    return 0
