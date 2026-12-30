"""FROGÉ CYBER — FastAPI Enterprise Application Server."""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import BASE_DIR, get_settings
from app.database import get_session_factory, init_db
from app.notifications import hub
from app.routers import (
    agents,
    ai,
    alerts,
    approvals,
    auth,
    detections,
    enrollment,
    events,
    governance,
    incidents,
    integrations,
    organizations,
    privacy,
    response,
    servers,
    system,
)
from app.seed import bootstrap_database
from app.worker import worker

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("froge.app")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    warnings = settings.validate_startup()
    for w in warnings:
        logger.warning("Startup config warning: %s", w)
    init_db()
    with get_session_factory()() as db:
        bootstrap_database(db)
    hub.set_loop(asyncio.get_running_loop())
    if settings.enable_embedded_worker:
        worker.start()
        logger.info("Embedded background worker started.")
    try:
        yield
    finally:
        if settings.enable_embedded_worker:
            worker.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="FROGÉ CYBER API",
        description="Enterprise AI-powered defensive cybersecurity operations platform.",
        version=settings.app_version,
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        redoc_url="/api/v1/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def request_context_and_security_headers(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
        request.state.request_id = req_id
        try:
            resp = await call_next(request)
        except Exception as exc:
            logger.exception("Unhandled error [%s]: %s", req_id, exc)
            resp = JSONResponse(
                status_code=500,
                content={"detail": "Internal server error.", "request_id": req_id},
            )
        resp.headers["X-Request-ID"] = req_id
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return resp

    # Register all /api/v1 routers
    for module in (
        auth,
        organizations,
        servers,
        enrollment,
        agents,
        events,
        detections,
        alerts,
        incidents,
        approvals,
        response,
        integrations,
        ai,
        privacy,
        governance,
        system,
    ):
        app.include_router(module.router)

    # Serve built React SPA when present (terminal-only web deployment)
    dist_dir = BASE_DIR / "dist"
    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/", include_in_schema=False)
    def serve_root():
        index = dist_dir / "index.html"
        if index.exists():
            return FileResponse(str(index))
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/api/v1/docs",
            "message": "API running. Build web UI with `npm run build` to serve frontend here.",
        }

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "API endpoint not found."})
        candidate = (dist_dir / full_path).resolve()
        if dist_dir.exists() and candidate.is_file() and str(candidate).startswith(str(dist_dir.resolve())):
            return FileResponse(str(candidate))
        index = dist_dir / "index.html"
        if index.exists():
            return FileResponse(str(index))
        return JSONResponse(status_code=404, content={"detail": "Not found."})

    return app


app = create_app()
