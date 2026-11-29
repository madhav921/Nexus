"""Read adapters for live telemetry backends: OpenSearch (logs), Prometheus (metrics), Tempo (traces).

They implement the same ports as ``SqlTelemetryStore`` so agents are backend-agnostic.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

import httpx

from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import CanonicalEvent, EventType, MetricPoint, Severity, Span, SpanStatus


def _first(d: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        cur: Any = d
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, ""):
            return cur
    return None


def opensearch_hit_to_event(hit: dict[str, Any]) -> CanonicalEvent:
    src = hit.get("_source", {})
    ts = _first(src, "@timestamp", "timestamp", "time", "observedTimestamp")
    sev = _first(src, "severity", "severityText", "severity.text", "level", "log.level")
    return CanonicalEvent(
        event_id=_first(src, "event_id") or "",
        timestamp=datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else datetime.now(UTC),
        source=_first(src, "source") or "opensearch",
        environment=_first(src, "environment", "resource.deployment.environment"),
        host=_first(src, "host", "host.name", "resource.host.name"),
        service=_first(src, "service", "service.name", "resource.service.name", "resource.service@name"),
        severity=Severity.parse(sev) if isinstance(sev, str | int) else None,
        event_type=EventType(src["event_type"])
        if src.get("event_type") in EventType._value2member_map_
        else EventType.LOG,
        message=str(_first(src, "message", "body", "log") or ""),
        trace_id=_first(src, "trace_id", "traceId"),
        span_id=_first(src, "span_id", "spanId"),
        src_ip=_first(src, "src_ip", "id.orig_h", "src_ip"),
        dst_ip=_first(src, "dst_ip", "id.resp_h"),
        community_id=_first(src, "community_id"),
        attributes=src.get("attributes", {}) if isinstance(src.get("attributes"), dict) else {},
        raw_ref=f"opensearch:{hit.get('_index')}/{hit.get('_id')}",
    )


class OpenSearchLogStore:
    def __init__(
        self,
        url: str,
        index: str,
        username: str | None = None,
        password: str | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> None:
        auth = (username, password) if username and password else None
        self.index = index
        self.client = client or httpx.AsyncClient(base_url=url, auth=auth, timeout=timeout)

    def build_query(self, q: LogQuery) -> dict[str, Any]:
        filters: list[dict[str, Any]] = [
            {"range": {"@timestamp": {"gte": q.start.isoformat(), "lte": q.end.isoformat()}}}
        ]
        if q.services:
            filters.append({"terms": {"service": q.services}})
        if q.hosts:
            filters.append({"terms": {"host": q.hosts}})
        if q.trace_id:
            filters.append({"term": {"trace_id": q.trace_id}})
        if q.sources:
            filters.append({"terms": {"source": q.sources}})
        if q.min_severity is not None:
            filters.append({"range": {"severity_num": {"gte": int(q.min_severity)}}})
        must: list[dict[str, Any]] = []
        if q.text:
            # match query: text is treated as data, never as query_string syntax
            must.append({"match": {"message": {"query": q.text, "operator": "and"}}})
        return {
            "size": q.limit,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"filter": filters, "must": must}},
        }

    async def search_logs(self, query: LogQuery) -> list[CanonicalEvent]:
        resp = await self.client.post(f"/{self.index}/_search", json=self.build_query(query))
        resp.raise_for_status()
        return [opensearch_hit_to_event(h) for h in resp.json().get("hits", {}).get("hits", [])]

    async def health(self) -> dict[str, Any]:
        resp = await self.client.get("/_cluster/health")
        resp.raise_for_status()
        return dict(resp.json())


# Logical metric names used by Nexus -> PromQL templates. `{service}` is substituted with a validated label value.
DEFAULT_PROMQL: dict[str, str] = {
    "request_rate": 'sum(rate(traces_span_metrics_calls_total{{service_name="{service}",span_kind="SPAN_KIND_SERVER"}}[1m]))',
    "error_rate": 'sum(rate(traces_span_metrics_calls_total{{service_name="{service}",span_kind="SPAN_KIND_SERVER",status_code="STATUS_CODE_ERROR"}}[1m])) / clamp_min(sum(rate(traces_span_metrics_calls_total{{service_name="{service}",span_kind="SPAN_KIND_SERVER"}}[1m])), 1e-9)',
    "latency_p99_ms": 'histogram_quantile(0.99, sum by (le) (rate(traces_span_metrics_duration_milliseconds_bucket{{service_name="{service}",span_kind="SPAN_KIND_SERVER"}}[1m])))',
    "cpu_utilization": 'avg(rate(container_cpu_usage_seconds_total{{container_label_com_docker_compose_service="{service}"}}[1m]))',
    "memory_bytes": 'avg(container_memory_working_set_bytes{{container_label_com_docker_compose_service="{service}"}})',
    "availability": 'avg(up{{job="{service}"}})',
}


def _safe_label(value: str) -> str:
    if not value or any(c in value for c in '"\\{}\n'):
        raise ValueError(f"unsafe label value: {value!r}")
    return value


class PrometheusMetricStore:
    def __init__(
        self,
        url: str,
        promql: dict[str, str] | None = None,
        client: httpx.AsyncClient | None = None,
        step_seconds: int = 30,
        timeout: float = 15.0,
    ) -> None:
        self.promql = promql or DEFAULT_PROMQL
        self.step = step_seconds
        self.client = client or httpx.AsyncClient(base_url=url, timeout=timeout)

    async def query_metric(
        self, tenant_id: str, name: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[MetricPoint]:
        template = self.promql.get(name)
        if template is None or service is None:
            return []
        query = template.format(service=_safe_label(service))
        resp = await self.client.get(
            "/api/v1/query_range",
            params={"query": query, "start": start.timestamp(), "end": end.timestamp(), "step": self.step},
        )
        resp.raise_for_status()
        points: list[MetricPoint] = []
        for series in resp.json().get("data", {}).get("result", []):
            for ts, val in series.get("values", []):
                try:
                    v = float(val)
                except ValueError:
                    continue
                if v != v:  # NaN
                    continue
                points.append(
                    MetricPoint(
                        name=name,
                        timestamp=datetime.fromtimestamp(float(ts), UTC),
                        value=v,
                        service=service,
                        labels=series.get("metric", {}),
                    )
                )
        return points

    async def list_series(
        self, tenant_id: str, start: datetime, end: datetime, service: str | None = None
    ) -> list[tuple[str, str | None]]:
        return [(name, service) for name in self.promql] if service else []

    async def health(self) -> dict[str, Any]:
        resp = await self.client.get("/-/ready")
        return {"status": "ok" if resp.status_code == 200 else "degraded"}


def _otlp_attr(attrs: list[dict[str, Any]], key: str) -> Any:
    for a in attrs or []:
        if a.get("key") == key:
            v = a.get("value", {})
            return next(iter(v.values()), None) if v else None
    return None


def _otlp_id(value: str | None) -> str | None:
    """Tempo returns ids base64-encoded in OTLP JSON; normalise to lowercase hex."""
    if not value:
        return None
    if all(c in "0123456789abcdefABCDEF" for c in value):
        return value.lower()
    try:
        return base64.b64decode(value).hex()
    except ValueError:
        return value


def otlp_to_spans(payload: dict[str, Any]) -> list[Span]:
    spans: list[Span] = []
    batches = payload.get("batches") or payload.get("resourceSpans") or []
    for batch in batches:
        service = _otlp_attr(batch.get("resource", {}).get("attributes", []), "service.name") or "unknown"
        for scope in batch.get("scopeSpans") or batch.get("instrumentationLibrarySpans") or []:
            for s in scope.get("spans", []):
                code = (s.get("status") or {}).get("code")
                status = (
                    SpanStatus.ERROR
                    if code in (2, "STATUS_CODE_ERROR")
                    else (SpanStatus.OK if code in (1, "STATUS_CODE_OK") else SpanStatus.UNSET)
                )
                spans.append(
                    Span(
                        trace_id=_otlp_id(s.get("traceId")) or "",
                        span_id=_otlp_id(s.get("spanId")) or "",
                        parent_span_id=_otlp_id(s.get("parentSpanId")),
                        service=service,
                        name=s.get("name", ""),
                        start=datetime.fromtimestamp(int(s["startTimeUnixNano"]) / 1e9, UTC),
                        end=datetime.fromtimestamp(int(s["endTimeUnixNano"]) / 1e9, UTC),
                        status=status,
                        status_message=(s.get("status") or {}).get("message"),
                        peer_service=_otlp_attr(s.get("attributes", []), "peer.service")
                        or _otlp_attr(s.get("attributes", []), "db.system"),
                    )
                )
    return spans


class TempoTraceStore:
    def __init__(
        self, url: str, client: httpx.AsyncClient | None = None, timeout: float = 15.0, max_traces: int = 20
    ) -> None:
        self.client = client or httpx.AsyncClient(base_url=url, timeout=timeout)
        self.max_traces = max_traces

    async def get_trace(self, tenant_id: str, trace_id: str) -> list[Span]:
        if not all(c in "0123456789abcdefABCDEF" for c in trace_id):
            raise ValueError("trace_id must be hex")
        resp = await self.client.get(f"/api/traces/{trace_id}")
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return otlp_to_spans(resp.json())

    async def find_spans(
        self,
        tenant_id: str,
        start: datetime,
        end: datetime,
        service: str | None = None,
        errors_only: bool = False,
        limit: int = 2000,
    ) -> list[Span]:
        conds = []
        if service:
            conds.append(f'resource.service.name = "{_safe_label(service)}"')
        if errors_only:
            conds.append("status = error")
        traceql = "{ " + " && ".join(conds) + " }" if conds else "{}"
        resp = await self.client.get(
            "/api/search",
            params={
                "q": traceql,
                "start": int(start.timestamp()),
                "end": int(end.timestamp()),
                "limit": self.max_traces,
            },
        )
        resp.raise_for_status()
        spans: list[Span] = []
        for t in resp.json().get("traces", [])[: self.max_traces]:
            spans.extend(await self.get_trace(tenant_id, t["traceID"]))
            if len(spans) >= limit:
                break
        return spans[:limit]

    async def health(self) -> dict[str, Any]:
        resp = await self.client.get("/ready")
        return {"status": "ok" if resp.status_code == 200 else "degraded"}
