"""FastAPI application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from nexus import __version__
from nexus.api.deps import get_services
from nexus.api.middleware import BodySizeLimit, CorrelationAndHeaders, RateLimiter
from nexus.api.routers import auth, incidents, observe, operations
from nexus.application.errors import AppError
from nexus.application.services import Services, build_services
from nexus.config import Environment, Settings, get_settings
from nexus.observability.logging import configure_logging, correlation_id
from nexus.observability.tracing import setup_tracing
from nexus.workers.tasks import InlineRunner

log = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, services: Services | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    setup_tracing(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        svc = services or app.state.services or await build_services(settings)
        app.state.services = svc
        try:
            recovered = await svc.recover_stale()
            if recovered:
                log.info("re-queued %d stale investigations", recovered)
        except Exception:
            log.exception("stale investigation recovery failed")
        yield
        if isinstance(svc.runner, InlineRunner):
            await svc.runner.drain(timeout=10)
        if services is None:
            await svc.container.close()

    prod = settings.environment == Environment.PRODUCTION
    app = FastAPI(
        title="Nexus Incident Intelligence API",
        version=__version__,
        lifespan=lifespan,
        docs_url=None if prod else "/docs",
        redoc_url=None if prod else "/redoc",
        description="Agentic incident investigation: multi-signal telemetry correlation, evidence-backed "
        "root cause analysis, network investigation and verified remediation.",
    )
    app.state.settings = settings
    app.state.services = services

    app.add_middleware(
        RateLimiter,
        per_minute=settings.api_rate_limit_per_minute,
        auth_per_minute=settings.auth_rate_limit_per_minute,
    )
    app.add_middleware(
        BodySizeLimit,
        max_bytes=settings.max_request_bytes,
        upload_max_bytes=settings.max_upload_bytes,
        upload_prefixes=("/api/v1/ingest/upload", "/api/v1/ingest/otlp", "/api/v1/ingest/lines"),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )
    app.add_middleware(CorrelationAndHeaders, hsts=prod)

    @app.exception_handler(AppError)
    async def app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content=_err(exc.code, exc.message))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [{"loc": list(e.get("loc", [])), "msg": e.get("msg")} for e in exc.errors()][:20]
        return JSONResponse(status_code=422, content=_err("validation_failed", "invalid request", details))

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error")
        return JSONResponse(status_code=500, content=_err("internal_error", "internal server error"))

    @app.get("/health", tags=["health"])
    async def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/ready", tags=["health"])
    async def ready(request: Request) -> JSONResponse:
        svc: Services = await get_services(request)
        checks: dict[str, str] = {}
        try:
            async with svc.container.db.session() as s:
                await s.execute(select(1))
            checks["database"] = "ok"
        except Exception as exc:
            checks["database"] = f"error: {type(exc).__name__}"
        if svc.container.redis is not None:
            try:
                await svc.container.redis.ping()
                checks["redis"] = "ok"
            except Exception as exc:
                checks["redis"] = f"error: {type(exc).__name__}"
        ok = all(v == "ok" for v in checks.values())
        return JSONResponse(
            status_code=200 if ok else 503,
            content={"status": "ready" if ok else "not_ready", "checks": checks},
        )

    app.include_router(auth.router)
    app.include_router(incidents.router)
    app.include_router(incidents.inv_router)
    app.include_router(operations.router)
    app.include_router(observe.router)

    static = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if static.is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str) -> FileResponse:
            return FileResponse(static / "index.html")

    return app


def _err(code: str, message: str, details: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {"error": {"code": code, "message": message, "request_id": correlation_id.get()}}
    if details:
        body["error"]["details"] = details
    return body
