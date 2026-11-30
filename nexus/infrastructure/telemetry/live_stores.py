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


def _get(d: Any, path: str) -> Any:
    """Look up a dotted path, accepting both nested objects and literal dotted keys (``{"service.name": ..}``)."""
    if not isinstance(d, dict):
        return None
    if path in d:
        return d[path]
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        head = ".".join(parts[:i])
        if head in d:
            found = _get(d[head], ".".join(parts[i:]))
            if found is not None:
                return found
    return None


def _first(d: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        cur = _get(d, path)
        if cur not in (None, "") and not isinstance(cur, dict | list):
            return cur
    return None


# OpenSearch documents come in two shapes: Nexus' canonical fields (Fluent Bit, the Nexus exporter) and the
# OTel Collector opensearch exporter's SS4O layout (body, severity.{text,number}, resource.service.name, traceId).
# Each logical field maps to the paths it may live at; queries match any of them.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "service": ("service", "attributes.service", "resource.service.name"),
    "host": ("host", "host.name", "resource.host.name"),
    "source": ("source", "attributes.source"),
    "trace_id": ("trace_id", "traceId"),
    "message": ("message", "body", "alert.signature"),
}

# OTel SeverityNumber ranges (1-4 TRACE ... 21-24 FATAL) -> Nexus severities, and the lowest number per severity.
_OTEL_SEVERITY_FLOOR = {
    Severity.TRACE: 1,
    Severity.DEBUG: 5,
    Severity.INFO: 9,
    Severity.WARNING: 13,
    Severity.ERROR: 17,
    Severity.CRITICAL: 21,
}


def otel_severity(number: int) -> Severity:
    for sev in sorted(_OTEL_SEVERITY_FLOOR, reverse=True):
        if number >= _OTEL_SEVERITY_FLOOR[sev]:
            return sev
    return Severity.TRACE


def _hit_severity(src: dict[str, Any]) -> Severity | None:
    sev = src.get("severity")
    if isinstance(sev, dict):
        text, number = sev.get("text"), sev.get("number")
        if isinstance(text, str) and text:
            return Severity.parse(text)
        return otel_severity(int(number)) if isinstance(number, int) else None
    if isinstance(sev, str | int) and not isinstance(sev, bool):
        return Severity.parse(sev)
    if isinstance(src.get("severity_num"), int):
        return Severity.parse(int(src["severity_num"]))
    level = _first(src, "severityText", "level", "log.level")
    return Severity.parse(level) if isinstance(level, str) else None


def opensearch_hit_to_event(hit: dict[str, Any]) -> CanonicalEvent:
    src = hit.get("_source", {})
    ts = _first(src, "@timestamp", "timestamp", "time", "observedTimestamp")
    attrs = src.get("attributes") if isinstance(src.get("attributes"), dict) else {}
    return CanonicalEvent(
        event_id=_first(src, "event_id") or "",
        timestamp=datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else datetime.now(UTC),
        source=_first(src, *FIELD_ALIASES["source"]) or "opensearch",
        environment=_first(src, "environment", "resource.deployment.environment"),
        host=_first(src, *FIELD_ALIASES["host"]),
        service=_first(src, *FIELD_ALIASES["service"]),
        severity=_hit_severity(src),
        event_type=EventType(src["event_type"])
        if src.get("event_type") in EventType._value2member_map_
        else EventType.LOG,
        message=str(_first(src, *FIELD_ALIASES["message"], "log") or ""),
        trace_id=_first(src, *FIELD_ALIASES["trace_id"]),
        span_id=_first(src, "span_id", "spanId"),
        src_ip=_first(src, "src_ip", "id.orig_h"),
        dst_ip=_first(src, "dst_ip", "dest_ip", "id.resp_h"),
        community_id=_first(src, "community_id"),
        attributes={k: v for k, v in attrs.items() if isinstance(v, str | int | float | bool)},
        raw_ref=f"opensearch:{hit.get('_index')}/{hit.get('_id')}",
    )


def _any_terms(logical: str, values: list[str]) -> dict[str, Any]:
    """Exact match on any alias; ``.keyword`` covers dynamically mapped text fields, the bare path keyword ones."""
    should = [
        {"terms": {f"{path}{suffix}": values}}
        for path in FIELD_ALIASES[logical]
        for suffix in ("", ".keyword")
    ]
    return {"bool": {"should": should, "minimum_should_match": 1}}


OPENSEARCH_PAGE = 10_000  # OpenSearch's default index.max_result_window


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
            filters.append(_any_terms("service", q.services))
        if q.hosts:
            filters.append(_any_terms("host", q.hosts))
        if q.trace_id:
            filters.append(_any_terms("trace_id", [q.trace_id]))
        if q.sources:
            filters.append(_any_terms("source", q.sources))
        if q.min_severity is not None:
            floor = Severity(q.min_severity)
            filters.append(
                {
                    "bool": {
                        "should": [
                            {"range": {"severity_num": {"gte": int(floor)}}},
                            {"range": {"severity.number": {"gte": _OTEL_SEVERITY_FLOOR[floor]}}},
                        ],
                        "minimum_should_match": 1,
                    }
                }
            )
        must: list[dict[str, Any]] = []
        if q.text:
            # match query: text is treated as data, never as query_string syntax
            must.append(
                {
                    "multi_match": {
                        "query": q.text,
                        "fields": list(FIELD_ALIASES["message"]),
                        "operator": "and",
                    }
                }
            )
        return {
            "size": min(q.limit, OPENSEARCH_PAGE),
            "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}],
            "query": {"bool": {"filter": filters, "must": must}},
        }

    async def search_logs(self, query: LogQuery) -> list[CanonicalEvent]:
        """Page with ``search_after``: OpenSearch rejects ``size`` above ``index.max_result_window`` (10k)."""
        body = self.build_query(query)
        hits: list[dict[str, Any]] = []
        while True:
            resp = await self.client.post(f"/{self.index}/_search", json=body)
            if resp.is_error:
                raise httpx.HTTPStatusError(
                    f"OpenSearch search failed ({resp.status_code}): {resp.text[:500]}",
                    request=resp.request,
                    response=resp,
                )
            page = resp.json().get("hits", {}).get("hits", [])
            hits.extend(page)
            if len(page) < body["size"] or len(hits) >= query.limit or "sort" not in page[-1]:
                break
            body = {
                **body,
                "search_after": page[-1]["sort"],
                "size": min(OPENSEARCH_PAGE, query.limit - len(hits)),
            }
        return [opensearch_hit_to_event(h) for h in hits[: query.limit]]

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
        # Tempo search returns matching *traces*; fetch them and keep the spans that match the predicates, the same
        # contract as the SQL and in-memory stores (callers that need whole traces use get_trace).
        spans: list[Span] = []
        for t in resp.json().get("traces", [])[: self.max_traces]:
            spans.extend(
                s
                for s in await self.get_trace(tenant_id, t["traceID"])
                if (not service or s.service == service) and (not errors_only or s.status == SpanStatus.ERROR)
            )
            if len(spans) >= limit:
                break
        return spans[:limit]

    async def health(self) -> dict[str, Any]:
        resp = await self.client.get("/ready")
        return {"status": "ok" if resp.status_code == 200 else "degraded"}
