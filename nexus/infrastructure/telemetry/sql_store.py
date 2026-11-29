"""SQL-backed telemetry store used in lite/demo mode and for imported datasets.

Implements every read port plus the writer. In live mode logs/metrics/traces are read from
OpenSearch/Prometheus/Tempo instead (see ``live_stores.py``); change events always live here.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import (
    CanonicalEvent,
    ChangeEvent,
    ChangeKind,
    DatasetProvenance,
    EventType,
    MetricPoint,
    Severity,
    Span,
    SpanStatus,
)
from nexus.infrastructure.db.models import (
    ChangeEventRecord,
    MetricPointRecord,
    SpanRecord,
    TelemetryEventRecord,
)
from nexus.infrastructure.db.session import Database

BATCH = 500


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class SqlTelemetryStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------------ writes
    async def _insert_ignore(self, session: AsyncSession, model: Any, rows: Sequence[dict[str, Any]]) -> None:
        if not rows:
            return
        dialect = session.bind.dialect.name if session.bind else "sqlite"
        insert_fn = pg_insert if dialect == "postgresql" else sqlite_insert
        for i in range(0, len(rows), BATCH):
            stmt = insert_fn(model).values(list(rows[i : i + BATCH])).on_conflict_do_nothing()
            await session.execute(stmt)

    async def write_events(self, tenant_id: str, events: list[CanonicalEvent]) -> int:
        rows = []
        for e in events:
            d = e.model_dump(exclude={"provenance"})
            d["severity"] = int(e.severity) if e.severity is not None else None
            d["event_type"] = e.event_type.value
            d["provenance"] = e.provenance.model_dump() if e.provenance else None
            d["tenant_id"] = tenant_id
            rows.append(d)
        async with self.db.session() as s:
            await self._insert_ignore(s, TelemetryEventRecord, rows)
        return len(rows)

    async def write_metrics(self, tenant_id: str, points: list[MetricPoint]) -> int:
        rows = [{**p.model_dump(), "tenant_id": tenant_id} for p in points]
        async with self.db.session() as s:
            for i in range(0, len(rows), BATCH):
                s.add_all(MetricPointRecord(**r) for r in rows[i : i + BATCH])
        return len(rows)

    async def write_spans(self, tenant_id: str, spans: list[Span]) -> int:
        rows = [{**sp.model_dump(), "status": sp.status.value, "tenant_id": tenant_id} for sp in spans]
        async with self.db.session() as s:
            await self._insert_ignore(s, SpanRecord, rows)
        return len(rows)

    async def write_changes(self, tenant_id: str, changes: list[ChangeEvent]) -> int:
        rows = [{**c.model_dump(), "kind": c.kind.value, "tenant_id": tenant_id} for c in changes]
        async with self.db.session() as s:
            await self._insert_ignore(s, ChangeEventRecord, rows)
        return len(rows)

    # ------------------------------------------------------------------ reads
    async def search_logs(self, query: LogQuery) -> list[CanonicalEvent]:
        t = TelemetryEventRecord
        conds = [t.tenant_id == query.tenant_id, t.timestamp >= query.start, t.timestamp <= query.end]
        if query.services:
            conds.append(t.service.in_(query.services))
        if query.hosts:
            conds.append(t.host.in_(query.hosts))
        if query.min_severity is not None:
            conds.append(t.severity >= int(query.min_severity))
        if query.trace_id:
            conds.append(t.trace_id == query.trace_id)
        if query.sources:
            conds.append(t.source.in_(query.sources))
        if query.event_types:
            conds.append(t.event_type.in_([e.value for e in query.event_types]))
        if query.ips:
            conds.append(or_(t.src_ip.in_(query.ips), t.dst_ip.in_(query.ips)))
        if query.text:
            conds.append(t.message.ilike(f"%{_escape_like(query.text)}%", escape="\\"))
        stmt = select(t).where(and_(*conds)).order_by(t.timestamp).limit(query.limit)
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).scalars().all()
        return [_event_from_row(r) for r in rows]

    async def query_metric(
        self, tenant_id: str, name: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[MetricPoint]:
        m = MetricPointRecord
        conds = [m.tenant_id == tenant_id, m.name == name, m.timestamp >= start, m.timestamp <= end]
        if service:
            conds.append(m.service == service)
        stmt = select(m).where(and_(*conds)).order_by(m.timestamp)
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).scalars().all()
        return [
            MetricPoint(
                name=r.name,
                timestamp=r.timestamp,
                value=r.value,
                service=r.service,
                host=r.host,
                labels=r.labels or {},
            )
            for r in rows
        ]

    async def list_series(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[tuple[str, str | None]]:
        m = MetricPointRecord
        conds = [m.tenant_id == tenant_id, m.timestamp >= start, m.timestamp <= end]
        if service:
            conds.append(m.service == service)
        stmt = select(m.name, m.service).where(and_(*conds)).distinct()
        async with self.db.session() as s:
            return [(r[0], r[1]) for r in (await s.execute(stmt)).all()]

    async def get_trace(self, tenant_id: str, trace_id: str) -> list[Span]:
        stmt = select(SpanRecord).where(SpanRecord.tenant_id == tenant_id, SpanRecord.trace_id == trace_id)
        async with self.db.session() as s:
            rows = (await s.execute(stmt.order_by(SpanRecord.start))).scalars().all()
        return [_span_from_row(r) for r in rows]

    async def find_spans(
        self,
        tenant_id: str,
        start: datetime,
        end: datetime,
        service: str | None = None,
        errors_only: bool = False,
        limit: int = 2000,
    ) -> list[Span]:
        sp = SpanRecord
        conds = [sp.tenant_id == tenant_id, sp.start >= start, sp.start <= end]
        if service:
            conds.append(sp.service == service)
        if errors_only:
            conds.append(sp.status == SpanStatus.ERROR.value)
        stmt = select(sp).where(and_(*conds)).order_by(sp.start).limit(limit)
        async with self.db.session() as s:
            rows = (await s.execute(stmt)).scalars().all()
        return [_span_from_row(r) for r in rows]

    async def get_changes(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[ChangeEvent]:
        c = ChangeEventRecord
        conds = [c.tenant_id == tenant_id, c.timestamp >= start, c.timestamp <= end]
        if service:
            conds.append(c.service == service)
        async with self.db.session() as s:
            rows = (await s.execute(select(c).where(and_(*conds)).order_by(c.timestamp))).scalars().all()
        return [
            ChangeEvent(
                change_id=r.change_id,
                timestamp=r.timestamp,
                kind=ChangeKind(r.kind),
                service=r.service,
                description=r.description,
                version=r.version,
                previous_version=r.previous_version,
                author=r.author,
                commit_sha=r.commit_sha,
                attributes=r.attributes or {},
            )
            for r in rows
        ]


def _event_from_row(r: TelemetryEventRecord) -> CanonicalEvent:
    return CanonicalEvent(
        event_id=r.event_id,
        timestamp=r.timestamp,
        source=r.source,
        environment=r.environment,
        host=r.host,
        service=r.service,
        severity=Severity.parse(r.severity) if r.severity is not None else None,
        event_type=EventType(r.event_type),
        message=r.message,
        template=r.template,
        template_id=r.template_id,
        trace_id=r.trace_id,
        span_id=r.span_id,
        request_id=r.request_id,
        error_code=r.error_code,
        src_ip=r.src_ip,
        dst_ip=r.dst_ip,
        src_port=r.src_port,
        dst_port=r.dst_port,
        community_id=r.community_id,
        attributes=r.attributes or {},
        raw_ref=r.raw_ref,
        provenance=DatasetProvenance(**r.provenance) if r.provenance else None,
        anomaly_label=r.anomaly_label,
    )


def _span_from_row(r: SpanRecord) -> Span:
    return Span(
        trace_id=r.trace_id,
        span_id=r.span_id,
        parent_span_id=r.parent_span_id,
        service=r.service,
        name=r.name,
        start=r.start,
        end=r.end,
        status=SpanStatus(r.status),
        status_message=r.status_message,
        peer_service=r.peer_service,
        attributes=r.attributes or {},
    )
