"""Orieon Backend -FastAPI application."""

import warnings
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")

import os
import time
import traceback
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import settings as app_settings
from .lifespan import lifespan
from .logging_setup import logger
from .public_routes import router as public_router
from .public_routes.site_content import invalidate_site_content_cache
from .routes import admin, auth, feedback, internal_jobs, issues, license, payment, telemetry, updates, web_dashboard
from .security import AdminAuditMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware

app = FastAPI(
    title="Orieon Backend",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Security middleware (order matters — outermost runs first)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AdminAuditMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in app_settings.CORS_ORIGINS.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# ── Request/response logging (innermost — runs closest to route handlers) ──
@app.middleware("http")
async def log_requests(request: Request, call_next):
    path = request.url.path
    if path in ("/health", "/api/ping"):
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    method = request.method

    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000

    logger.info(
        f"{method} {path} | {response.status_code} | {elapsed_ms:.1f}ms | IP: {client_ip}"
    )
    return response


app.include_router(auth.router)
app.include_router(license.router)
app.include_router(telemetry.router)
app.include_router(feedback.router)
app.include_router(issues.router)
app.include_router(payment.router)
app.include_router(admin.router)
app.include_router(updates.router)
app.include_router(web_dashboard.router)
app.include_router(internal_jobs.router)
app.include_router(public_router)


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ── HTTP exception handler — logs 4xx/5xx with context ─────────────────────
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    ip = _ip(request)
    if exc.status_code >= 500:
        logger.error(f"{request.method} {request.url.path} → {exc.status_code} | IP: {ip} | {exc.detail}")
    elif exc.status_code >= 400:
        logger.warning(f"{request.method} {request.url.path} → {exc.status_code} | IP: {ip} | {exc.detail}")
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


# ── Global exception handler — catches unhandled 500s ───────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return await http_exception_handler(request, exc)
    ip = _ip(request)
    logger.error(
        f"UNHANDLED {request.method} {request.url.path} | IP: {ip} | "
        f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
    )
    from .discord import alert_error
    alert_error(f"{request.method} {request.url.path}", f"{type(exc).__name__}: {exc}", ip)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Please try again later."},
    )


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"detail": "Not found"})
    return HTMLResponse(status_code=404, content="Not found")


# ── Serve app static files (logos, assets) ───────────────────────────────────
_static_dir = Path(__file__).resolve().parent / "static"
if _static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# ── Serve admin panel static files ───────────────────────────────────────────
# Mount admin SPA if dist folder exists (built with: cd admin && npm run build)
_admin_dist = Path(__file__).resolve().parent.parent.parent / "admin" / "dist"
if _admin_dist.is_dir():
    # Catch-all for SPA routes — serve index.html for any /admin/* path
    from fastapi.responses import FileResponse

    @app.get("/admin/{full_path:path}")
    async def admin_spa(full_path: str):
        # Reject path components that attempt traversal
        if ".." in full_path or "\\" in full_path:
            raise HTTPException(status_code=403, detail="Forbidden")
        # Prevent path traversal — resolve and verify path stays within dist
        # Use os.path.normcase for case-insensitive comparison on Windows
        admin_root = str(_admin_dist.resolve())
        file_path = (_admin_dist / full_path).resolve()
        if not os.path.normcase(str(file_path)).startswith(os.path.normcase(admin_root)):
            raise HTTPException(status_code=403, detail="Forbidden")
        if file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(_admin_dist / "index.html")

    app.mount("/admin", StaticFiles(directory=str(_admin_dist), html=True), name="admin")
