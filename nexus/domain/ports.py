"""Interfaces (ports) the intelligence and agent layers depend on. Infrastructure provides implementations."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from pydantic import BaseModel, Field

from nexus.domain.telemetry import CanonicalEvent, ChangeEvent, EventType, MetricPoint, Severity, Span


class LogQuery(BaseModel):
    tenant_id: str
    start: datetime
    end: datetime
    services: list[str] | None = None
    hosts: list[str] | None = None
    min_severity: Severity | None = None
    text: str | None = None
    trace_id: str | None = None
    sources: list[str] | None = None
    event_types: list[EventType] | None = None
    ips: list[str] | None = None
    limit: int = Field(default=1000, ge=1, le=20000)


class LogStore(Protocol):
    async def search_logs(self, query: LogQuery) -> list[CanonicalEvent]: ...


class MetricStore(Protocol):
    async def query_metric(
        self, tenant_id: str, name: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[MetricPoint]: ...

    async def list_series(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[tuple[str, str | None]]: ...


class TraceStore(Protocol):
    async def get_trace(self, tenant_id: str, trace_id: str) -> list[Span]: ...

    async def find_spans(
        self,
        tenant_id: str,
        start: datetime,
        end: datetime,
        service: str | None = None,
        errors_only: bool = False,
        limit: int = 2000,
    ) -> list[Span]: ...


class ChangeStore(Protocol):
    async def get_changes(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[ChangeEvent]: ...


class TelemetryWriter(Protocol):
    async def write_events(self, tenant_id: str, events: list[CanonicalEvent]) -> int: ...
    async def write_metrics(self, tenant_id: str, points: list[MetricPoint]) -> int: ...
    async def write_spans(self, tenant_id: str, spans: list[Span]) -> int: ...
    async def write_changes(self, tenant_id: str, changes: list[ChangeEvent]) -> int: ...


class TelemetryGateway:
    """Groups the read stores the investigation uses. Each signal may come from a different backend."""

    def __init__(
        self, logs: LogStore, metrics: MetricStore, traces: TraceStore, changes: ChangeStore
    ) -> None:
        self.logs = logs
        self.metrics = metrics
        self.traces = traces
        self.changes = changes
