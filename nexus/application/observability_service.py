"""Read models for the operations dashboard: service watchlist, metric series, event markers and log streams.

Everything is tenant-scoped and read through the same telemetry ports the agents use, so the dashboard works
unchanged with the Nexus database (lite/demo) or live OpenSearch/Prometheus/Tempo.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select

from nexus.application.auth_service import Principal
from nexus.application.container import Container, load_topology
from nexus.application.errors import ValidationFailed
from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import MetricPoint, Severity
from nexus.infrastructure.db.models import Incident
from nexus.intelligence.metrics_analysis import LOWER_IS_WORSE, analyze_metric

MAX_WINDOW = timedelta(days=7)
WATCH_METRICS = ("error_rate", "latency_p99_ms", "request_rate", "availability")


def _check_window(start: datetime, end: datetime) -> None:
    if end <= start:
        raise ValidationFailed("end must be after start")
    if end - start > MAX_WINDOW:
        raise ValidationFailed("window may not exceed 7 days")


def downsample(points: list[MetricPoint], start: datetime, end: datetime, buckets: int) -> list[list[float]]:
    """Average into fixed time buckets -> [[unix_seconds, value], ...] (empty buckets omitted)."""
    if not points:
        return []
    span = max((end - start).total_seconds(), 1.0)
    width = span / buckets
    acc: dict[int, list[float]] = {}
    for p in points:
        idx = min(int((p.timestamp - start).total_seconds() // width), buckets - 1)
        if idx >= 0:
            acc.setdefault(idx, []).append(p.value)
    return [
        [round(start.timestamp() + (i + 0.5) * width, 3), round(sum(v) / len(v), 6)]
        for i, v in sorted(acc.items())
    ]


def _pct(cur: float | None, prev: float | None) -> float | None:
    if cur is None or prev is None or abs(prev) < 1e-12:
        return None
    return round((cur - prev) / abs(prev) * 100, 1)


def _mean(points: list[MetricPoint]) -> float | None:
    return sum(p.value for p in points) / len(points) if points else None


class ObservabilityService:
    def __init__(self, c: Container) -> None:
        self.c = c

    async def catalog(self, p: Principal, start: datetime, end: datetime) -> dict[str, Any]:
        _check_window(start, end)
        series = await self.c.gateway.metrics.list_series(p.tenant_id, start, end)
        services = {s for _, s in series if s}
        if not services:
            services = {n for e in load_topology(self.c.settings.static_topology) for n in e}
        metrics = sorted({n for n, _ in series})
        return {
            "services": sorted(services),
            "metrics": metrics,
            "series": [
                {"metric": n, "service": s} for n, s in sorted(series, key=lambda x: (x[0], x[1] or ""))
            ],
        }

    async def series(
        self, p: Principal, metric: str, services: list[str], start: datetime, end: datetime, points: int
    ) -> dict[str, Any]:
        _check_window(start, end)
        if not metric.replace("_", "").isalnum() or len(services) > 12 or not 10 <= points <= 2000:
            raise ValidationFailed("invalid metric, too many services (max 12) or points out of 10-2000")
        out = []
        for svc in services or [None]:  # type: ignore[list-item]
            raw = await self.c.gateway.metrics.query_metric(p.tenant_id, metric, start, end, svc)
            out.append({"service": svc, "points": downsample(raw, start, end, points)})
        return {"metric": metric, "start": start.isoformat(), "end": end.isoformat(), "series": out}

    async def _service_row(self, p: Principal, svc: str, start: datetime, end: datetime) -> dict[str, Any]:
        prev_start = start - (end - start)
        row: dict[str, Any] = {"service": svc, "metrics": {}}
        anomalies: list[str] = []
        for name in WATCH_METRICS:
            cur = await self.c.gateway.metrics.query_metric(p.tenant_id, name, start, end, svc)
            if not cur:
                continue
            prev = await self.c.gateway.metrics.query_metric(p.tenant_id, name, prev_start, start, svc)
            tail = cur[-max(1, len(cur) // 10) :]  # "last" = mean of the most recent 10% of the window
            last = _mean(tail)
            anomaly = analyze_metric(name, svc, prev, cur) if len(prev) >= 3 else None
            if anomaly:
                anomalies.append(name)
            row["metrics"][name] = {
                "last": None if last is None else round(last, 6),
                "change_pct": _pct(_mean(cur), _mean(prev)),
                "anomalous": anomaly is not None,
                "higher_is_worse": name not in LOWER_IS_WORSE,
                "spark": [v for _, v in downsample(cur, start, end, 40)],
            }
        m = row["metrics"]
        err = (m.get("error_rate") or {}).get("last") or 0.0
        avail = (m.get("availability") or {}).get("last")
        if (avail is not None and avail < 0.99) or err >= 0.1:
            row["status"] = "critical"
        elif anomalies or err >= 0.02:
            row["status"] = "warning"
        else:
            row["status"] = "ok" if m else "no_data"
        row["anomalies"] = anomalies
        return row

    async def watchlist(self, p: Principal, start: datetime, end: datetime) -> dict[str, Any]:
        _check_window(start, end)
        cat = await self.catalog(p, start, end)
        rows = await asyncio.gather(*(self._service_row(p, s, start, end) for s in cat["services"][:60]))
        rank = {"critical": 0, "warning": 1, "ok": 2, "no_data": 3}
        rows = sorted(rows, key=lambda r: (rank[r["status"]], r["service"]))
        return {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "services": rows,
            "summary": dict(Counter(r["status"] for r in rows)),
        }

    async def events(
        self, p: Principal, start: datetime, end: datetime, service: str | None
    ) -> dict[str, Any]:
        """Chart markers: deploy/config/flag changes and incidents overlapping the window."""
        _check_window(start, end)
        changes = await self.c.gateway.changes.get_changes(p.tenant_id, start, end, service)
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(Incident)
                        .where(
                            Incident.tenant_id == p.tenant_id,
                            Incident.window_end >= start,
                            Incident.window_start <= end,
                        )
                        .order_by(Incident.created_at.desc())
                        .limit(50)
                    )
                )
                .scalars()
                .all()
            )
        incidents = []
        for i in rows:
            rep = i.report or {}
            onset = rep.get("onset") or i.window_start.isoformat()
            if (
                service
                and service not in (i.services or [])
                and service not in rep.get("affected_services", [])
            ):
                continue
            top = rep.get("top_hypothesis") or {}
            incidents.append(
                {
                    "id": i.id,
                    "title": i.title,
                    "severity": i.severity,
                    "status": i.status,
                    "onset": onset,
                    "root_cause": f"{top.get('category')} @ {top.get('component')}" if top else None,
                }
            )
        return {"changes": [c.model_dump(mode="json") for c in changes], "incidents": incidents}

    async def logs(
        self,
        p: Principal,
        start: datetime,
        end: datetime,
        service: str | None,
        min_severity: int | None,
        text: str | None,
        limit: int,
    ) -> dict[str, Any]:
        _check_window(start, end)
        if not 1 <= limit <= 500 or (text and len(text) > 200):
            raise ValidationFailed("limit must be 1-500 and q at most 200 chars")
        events = await self.c.gateway.logs.search_logs(
            LogQuery(
                tenant_id=p.tenant_id,
                start=start,
                end=end,
                services=[service] if service else None,
                min_severity=Severity.parse(min_severity) if min_severity is not None else None,
                text=text or None,
                limit=5000,
            )
        )
        recent = sorted(events, key=lambda e: e.timestamp, reverse=True)[:limit]
        return {
            "total_scanned": len(events),
            "events": [
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat(),
                    "service": e.service or e.host,
                    "severity": e.severity.name if e.severity is not None else None,
                    "source": e.source,
                    "message": e.message[:500],
                    "trace_id": e.trace_id,
                }
                for e in recent
            ],
        }

    async def log_volume(
        self, p: Principal, start: datetime, end: datetime, service: str | None, buckets: int
    ) -> dict[str, Any]:
        """Histogram of log volume by severity (the 'volume' pane under the main chart)."""
        _check_window(start, end)
        if not 10 <= buckets <= 500:
            raise ValidationFailed("buckets must be 10-500")
        events = await self.c.gateway.logs.search_logs(
            LogQuery(
                tenant_id=p.tenant_id,
                start=start,
                end=end,
                services=[service] if service else None,
                limit=20000,
            )
        )
        width = max((end - start).total_seconds(), 1.0) / buckets
        hist: dict[int, Counter[str]] = {}
        for e in events:
            idx = min(int((e.timestamp - start).total_seconds() // width), buckets - 1)
            sev = (
                "error"
                if (e.severity or 0) >= Severity.ERROR
                else "warning"
                if (e.severity or 0) >= Severity.WARNING
                else "info"
            )
            hist.setdefault(idx, Counter())[sev] += 1
        return {
            "buckets": [
                {"t": round(start.timestamp() + (i + 0.5) * width, 3), **dict(c)}
                for i, c in sorted(hist.items())
            ],
            "truncated": len(events) >= 20000,
        }
