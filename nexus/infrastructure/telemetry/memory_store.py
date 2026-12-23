"""In-memory implementation of the telemetry ports (benchmarks, unit tests, one-shot CLI runs)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import CanonicalEvent, ChangeEvent, MetricPoint, Span, SpanStatus


class MemoryTelemetryStore:
    def __init__(self) -> None:
        self.events: dict[str, list[CanonicalEvent]] = defaultdict(list)
        self.metrics: dict[str, list[MetricPoint]] = defaultdict(list)
        self.spans: dict[str, list[Span]] = defaultdict(list)
        self.changes: dict[str, list[ChangeEvent]] = defaultdict(list)
        self._event_ids: dict[str, set[str]] = defaultdict(set)
        self._series: dict[tuple[str, str, str | None], list[MetricPoint]] = defaultdict(list)
        self._traces: dict[tuple[str, str], list[Span]] = defaultdict(list)

    async def write_events(self, tenant_id: str, events: list[CanonicalEvent]) -> int:
        ids = self._event_ids[tenant_id]
        n = 0
        for e in events:
            if e.event_id not in ids:
                ids.add(e.event_id)
                self.events[tenant_id].append(e)
                n += 1
        self.events[tenant_id].sort(key=lambda e: e.timestamp)
        return n

    async def write_metrics(self, tenant_id: str, points: list[MetricPoint]) -> int:
        self.metrics[tenant_id].extend(points)
        self.metrics[tenant_id].sort(key=lambda p: p.timestamp)
        for p in points:
            self._series[(tenant_id, p.name, p.service)].append(p)
        for key in {(tenant_id, p.name, p.service) for p in points}:
            self._series[key].sort(key=lambda p: p.timestamp)
        return len(points)

    async def write_spans(self, tenant_id: str, spans: list[Span]) -> int:
        self.spans[tenant_id].extend(spans)
        for s in spans:
            self._traces[(tenant_id, s.trace_id)].append(s)
        return len(spans)

    async def write_changes(self, tenant_id: str, changes: list[ChangeEvent]) -> int:
        existing = {c.change_id for c in self.changes[tenant_id]}
        new = [c for c in changes if c.change_id not in existing]
        self.changes[tenant_id].extend(new)
        return len(new)

    async def search_logs(self, query: LogQuery) -> list[CanonicalEvent]:
        out = []
        text = query.text.lower() if query.text else None
        for e in self.events[query.tenant_id]:
            if e.timestamp < query.start or e.timestamp > query.end:
                continue
            if query.services and e.service not in query.services:
                continue
            if query.hosts and e.host not in query.hosts:
                continue
            if query.min_severity is not None and (e.severity is None or e.severity < query.min_severity):
                continue
            if query.trace_id and e.trace_id != query.trace_id:
                continue
            if query.sources and e.source not in query.sources:
                continue
            if query.event_types and e.event_type not in query.event_types:
                continue
            if query.ips and e.src_ip not in query.ips and e.dst_ip not in query.ips:
                continue
            if text and text not in e.message.lower():
                continue
            out.append(e)
            if len(out) >= query.limit:
                break
        return out

    async def query_metric(
        self, tenant_id: str, name: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[MetricPoint]:
        points = (
            self._series.get((tenant_id, name, service), [])
            if service is not None
            else [p for p in self.metrics[tenant_id] if p.name == name]
        )
        return [p for p in points if start <= p.timestamp <= end]

    async def list_series(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[tuple[str, str | None]]:
        return sorted(
            {
                (p.name, p.service)
                for p in self.metrics[tenant_id]
                if start <= p.timestamp <= end and (service is None or p.service == service)
            },
            key=lambda x: (x[0], x[1] or ""),
        )

    async def get_trace(self, tenant_id: str, trace_id: str) -> list[Span]:
        return sorted(self._traces.get((tenant_id, trace_id), []), key=lambda s: s.start)

    async def find_spans(
        self,
        tenant_id: str,
        start: datetime,
        end: datetime,
        service: str | None = None,
        errors_only: bool = False,
        limit: int = 2000,
    ) -> list[Span]:
        out = []
        for s in self.spans[tenant_id]:
            if (
                start <= s.start <= end
                and (service is None or s.service == service)
                and (not errors_only or s.status == SpanStatus.ERROR)
            ):
                out.append(s)
                if len(out) >= limit:
                    break
        return out

    async def get_changes(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[ChangeEvent]:
        return sorted(
            (
                c
                for c in self.changes[tenant_id]
                if start <= c.timestamp <= end and (service is None or c.service == service)
            ),
            key=lambda c: c.timestamp,
        )
