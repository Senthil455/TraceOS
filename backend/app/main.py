from __future__ import annotations

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from .api.routes import dashboard, events, files, investigations, reports, security, services, settings as settings_routes, system
from .collectors.manager import collector_manager
from .config import get_settings, validate_production_settings
from .core.logging import configure_logging
from .core.rate_limit import RateLimitMiddleware
from .core.security import ToolAccessDenied, load_admin_token
from .database import SessionLocal, assert_database_at_head, init_db
from .services.settings_service import get_setting

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger("traceos.main")
_scheduler_task: asyncio.Task | None = None


SPA_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
)


async def _scheduler_loop(stop_event: asyncio.Event) -> None:
    """Run collection cycles at the configured interval, starting immediately."""
    while not stop_event.is_set():
        db = SessionLocal()
        try:
            cycle_task = asyncio.create_task(asyncio.to_thread(collector_manager.run_cycle, db, trigger="scheduled"))
            try:
                await asyncio.shield(cycle_task)
            except asyncio.CancelledError:
                # A worker thread cannot be cancelled. Let the current cycle finish
                # before the session is closed by the finally block.
                try:
                    await cycle_task
                except Exception:
                    logger.exception("Scheduled collection failed during shutdown")
                raise
            interval = int(get_setting(db, "collection_interval_seconds", 5) or 5)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled collection failed")
            interval = 10
        finally:
            db.close()
        interval = max(2, min(interval, 3600))
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _scheduler_task
    validate_production_settings(settings)
    if settings.env.strip().lower() == "production":
        assert_database_at_head()
    else:
        init_db()
    token, source = load_admin_token(settings)
    logger.info("TraceOS starting. Admin token source: %s (token value is never logged).", source)
    stop_event = asyncio.Event()
    if settings.scheduler_enabled:
        _scheduler_task = asyncio.create_task(_scheduler_loop(stop_event), name="traceos-collector")
    try:
        yield
    finally:
        stop_event.set()
        if _scheduler_task is not None:
            try:
                # Give the current collection cycle time to finish before forcing cancel.
                await asyncio.wait_for(asyncio.shield(_scheduler_task), timeout=20)
            except asyncio.TimeoutError:
                _scheduler_task.cancel()
                try:
                    await _scheduler_task
                except (asyncio.CancelledError, Exception):
                    pass
            except (asyncio.CancelledError, Exception):
                pass


app = FastAPI(
    title="TraceOS API",
    description="Autonomous digital forensics and system investigation platform. Every change has a story. Uncover it.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.env != "production" else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.env != "production" else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Request-ID", "X-Content-SHA256", "Content-Disposition"],
)
app.add_middleware(RateLimitMiddleware, limit=600, window_seconds=60)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request_id = uuid.uuid4().hex[:12]
    started = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    # API responses and SPA assets do not need inline scripts. Report HTML is returned as an attachment.
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    else:
        response.headers["Content-Security-Policy"] = SPA_CSP
        if request.url.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-store"
    logger.info(
        "request",
        extra={"event": "http.request", "request_id": request_id, "method": request.method, "path": request.url.path, "status": response.status_code, "duration_ms": duration_ms, "client": request.client.host if request.client else None},
    )
    return response


@app.exception_handler(ToolAccessDenied)
async def tool_access_denied_handler(_request: Request, exc: ToolAccessDenied):
    return JSONResponse(status_code=403, content={"detail": f"Access denied: {exc.reason}", "resource": exc.resource})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception):
    logger.exception("Unhandled server error")
    return JSONResponse(status_code=500, content={"detail": "Internal server error. The details were written to the server log."})


app.include_router(system.router)
app.include_router(dashboard.router)
app.include_router(events.router)
app.include_router(files.router)
app.include_router(services.router)
app.include_router(investigations.router)
app.include_router(reports.router)
app.include_router(security.router)
app.include_router(settings_routes.router)


@app.get("/api/health", tags=["health"])
def health() -> dict[str, object]:
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
        finally:
            db.close()
        database_ok = True
    except Exception:
        database_ok = False
    return {"status": "ok" if database_ok else "degraded", "service": "traceos", "version": "1.0.0", "database": database_ok}


# Serve the built dashboard from the same process in production or single-port local use.
_frontend_dist = Path(settings.frontend_dist)
if (_frontend_dist / "index.html").is_file():
    assets_dir = _frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path == "api":
            raise HTTPException(status_code=404, detail="API route not found.")
        candidate = (_frontend_dist / full_path).resolve(strict=False)
        if _frontend_dist.resolve() in candidate.parents and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(_frontend_dist / "index.html"))
