"""Operations-dashboard read API (watchlist, metric series, markers, logs, log volume)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query

from nexus.api.deps import PrincipalDep, ServicesDep

router = APIRouter(prefix="/api/v1/observe", tags=["observe"])


@router.get("/catalog")
async def catalog(start: datetime, end: datetime, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    return await services.observability.catalog(p, start, end)


@router.get("/watchlist")
async def watchlist(start: datetime, end: datetime, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    return await services.observability.watchlist(p, start, end)


@router.get("/series")
async def series(
    p: PrincipalDep,
    services: ServicesDep,
    metric: str = Query(max_length=100),
    start: datetime = Query(),
    end: datetime = Query(),
    service: list[str] = Query(default=[]),
    points: int = Query(300),
) -> dict[str, Any]:
    return await services.observability.series(p, metric, service, start, end, points)


@router.get("/events")
async def events(
    start: datetime,
    end: datetime,
    p: PrincipalDep,
    services: ServicesDep,
    service: str | None = Query(None, max_length=200),
) -> dict[str, Any]:
    return await services.observability.events(p, start, end, service)


@router.get("/logs")
async def logs(
    start: datetime,
    end: datetime,
    p: PrincipalDep,
    services: ServicesDep,
    service: str | None = Query(None, max_length=200),
    min_severity: int | None = Query(None, ge=0, le=50),
    q: str | None = Query(None, max_length=200),
    limit: int = Query(200),
) -> dict[str, Any]:
    return await services.observability.logs(p, start, end, service, min_severity, q, limit)


@router.get("/log-volume")
async def log_volume(
    start: datetime,
    end: datetime,
    p: PrincipalDep,
    services: ServicesDep,
    service: str | None = Query(None, max_length=200),
    buckets: int = Query(120),
) -> dict[str, Any]:
    return await services.observability.log_volume(p, start, end, service, buckets)
