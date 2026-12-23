"""Read-only diagnostic tools (plus create_incident / remediation planning) with explicit I/O schemas."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from nexus.domain.investigation import (
    RemediationPlan,
    RootCauseHypothesis,
    SimilarIncident,
    VerificationResult,
)
from nexus.domain.ports import LogQuery, TelemetryGateway
from nexus.domain.telemetry import CanonicalEvent, ChangeEvent, EventType, MetricPoint, Severity, Span
from nexus.intelligence.call_analysis import CallFinding, analyze_calls
from nexus.intelligence.log_patterns import LogPatternAnalyzer, burst_onset, compare_windows, dedupe
from nexus.intelligence.metrics_analysis import analyze_metric
from nexus.intelligence.network_analysis import analyze_network, correlate_by_community_id
from nexus.intelligence.signatures import referenced_dependency, tags_for
from nexus.intelligence.topology import ServiceGraph
from nexus.intelligence.traces_analysis import analyze_spans, summarize_trace
from nexus.knowledge.base import KnowledgeBase, RetrievedChunk
from nexus.tools.registry import ToolContext, ToolError, ToolRegistry, ToolSpec

MAX_WINDOW_HOURS = 72


class Window(BaseModel):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _check(self) -> Window:
        if self.end <= self.start:
            raise ValueError("end must be after start")
        if (self.end - self.start).total_seconds() > MAX_WINDOW_HOURS * 3600:
            raise ValueError(f"window may not exceed {MAX_WINDOW_HOURS}h")
        return self


class BaselineWindow(Window):
    baseline_start: datetime
    baseline_end: datetime


def _service_list(cls: Any, v: list[str] | None) -> list[str] | None:
    if v is None:
        return None
    if len(v) > 50:
        raise ValueError("at most 50 services")
    for s in v:
        if not s or len(s) > 200 or any(c in s for c in "\n\r\"'`;{}"):
            raise ValueError(f"invalid service name {s!r}")
    return v


# ----------------------------------------------------------------------------- schemas
class SearchLogsIn(Window):
    services: list[str] | None = None
    min_severity: Severity | None = None
    text: str | None = Field(default=None, max_length=200)
    trace_id: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=200, ge=1, le=1000)
    check_services = field_validator("services")(_service_list)


class SearchLogsOut(BaseModel):
    events: list[CanonicalEvent]
    truncated: bool


class PatternOut(BaseModel):
    template_id: str
    template: str
    incident_count: int
    baseline_count: int
    rate_ratio: float
    novel: bool
    max_severity: int
    services: dict[str, int]
    tags: list[str]
    dependency: str | None
    first_seen: datetime | None
    sample_event_ids: list[str]


class LogPatternsIn(BaselineWindow):
    services: list[str] | None = None
    min_severity: Severity | None = Severity.WARNING
    top: int = Field(default=25, ge=1, le=100)
    check_services = field_validator("services")(_service_list)


class LogPatternsOut(BaseModel):
    patterns: list[PatternOut]
    incident_events: int
    baseline_events: int


class QueryMetricsIn(Window):
    name: str = Field(max_length=100, pattern=r"^[a-zA-Z_][a-zA-Z0-9_]*$")
    service: str | None = Field(default=None, max_length=200)
    max_points: int = Field(default=200, ge=10, le=2000)


class QueryMetricsOut(BaseModel):
    points: list[MetricPoint]


class MetricCheck(BaseModel):
    name: str
    service: str | None
    anomalous: bool
    baseline_mean: float | None = None
    incident_mean: float | None = None
    incident_max: float | None = None
    robust_z: float | None = None
    onset: datetime | None = None
    trend_slope_per_min: float | None = None
    trend_r2: float | None = None
    threshold_breach: bool = False
    direction: str | None = None
    score: float = 0.0
    points: int = 0


class MetricAnomaliesIn(BaselineWindow):
    services: list[str] | None = None
    metrics: list[str] | None = None
    check_services = field_validator("services")(_service_list)


class MetricAnomaliesOut(BaseModel):
    checks: list[MetricCheck]


class GetTraceIn(BaseModel):
    trace_id: str = Field(pattern=r"^[0-9a-fA-F]{8,64}$")


class GetTraceOut(BaseModel):
    spans: list[Span]
    call_path: list[str]
    deepest_failure_service: str | None
    earliest_failure_service: str | None


class TraceAnalysisIn(BaselineWindow):
    max_traces: int = Field(default=150, ge=1, le=1000)


class TraceAnalysisOut(BaseModel):
    traces_analyzed: int
    failed_traces: int
    origin_failures: dict[str, int]
    origin_messages: dict[str, dict[str, int]]
    slow_services: dict[str, dict[str, float]]
    error_edges: list[tuple[str, str, int]]
    propagation_paths: list[tuple[list[str], int]]
    sample_traces: dict[str, list[str]]
    call_findings: list[CallFinding] = Field(default_factory=list)


class TopologyIn(Window):
    pass


class TopologyOut(BaseModel):
    edges: list[tuple[str, str]]
    observed_edges: list[tuple[str, str, int]]


class DeploymentHistoryIn(Window):
    service: str | None = Field(default=None, max_length=200)


class DeploymentHistoryOut(BaseModel):
    changes: list[ChangeEvent]


class HistoricalSearchIn(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    services: list[str] | None = None
    k: int = Field(default=5, ge=1, le=20)


class HistoricalSearchOut(BaseModel):
    incidents: list[SimilarIncident]


class RunbookSearchIn(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    services: list[str] | None = None
    k: int = Field(default=4, ge=1, le=20)


class RunbookSearchOut(BaseModel):
    chunks: list[RetrievedChunk]


class NetworkFindingOut(BaseModel):
    kind: str
    confirmed: bool
    summary: str
    src: str | None
    dst: str | None
    score: float
    event_ids: list[str]
    data: dict[str, Any]
    first_seen: datetime | None


class NetworkQueryIn(Window):
    ips: list[str] | None = Field(default=None, max_length=50)
    limit: int = Field(default=5000, ge=1, le=20000)


class NetworkQueryOut(BaseModel):
    events_scanned: int
    findings: list[NetworkFindingOut]
    cross_sensor_flows: int
    sample_events: list[CanonicalEvent]


class CreateIncidentIn(Window):
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=5000)
    services: list[str] = Field(default_factory=list)


class CreateIncidentOut(BaseModel):
    incident_id: str


class RemediationPlanIn(BaseModel):
    hypothesis: RootCauseHypothesis
    runbook_refs: list[str] = Field(default_factory=list)


class VerifyRecoveryIn(BaseModel):
    before: BaselineWindow
    after: Window
    services: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list, max_length=20)
    failure_signatures: list[str] = Field(default_factory=list, max_length=20)
    metrics: list[str] = Field(default_factory=lambda: ["error_rate", "latency_p99_ms", "availability"])
    check_services = field_validator("services")(_service_list)


# ----------------------------------------------------------------------------- dependencies
@dataclass
class ToolDeps:
    gateway: TelemetryGateway
    knowledge: KnowledgeBase | None = None
    static_topology: list[tuple[str, str]] = field(default_factory=list)
    create_incident: Callable[[str, CreateIncidentIn], Awaitable[str]] | None = None
    plan_remediation: Callable[[RootCauseHypothesis, list[str], str], RemediationPlan] | None = None
    verify: Callable[[ToolContext, VerifyRecoveryIn], Awaitable[VerificationResult]] | None = None
    known_services: set[str] = field(default_factory=set)
    max_trace_spans: int = 4000
    call_path_analysis: bool = True


DEFAULT_METRICS = [
    "error_rate",
    "latency_p99_ms",
    "request_rate",
    "availability",
    "cpu_utilization",
    "memory_bytes",
    "restarts",
    "db_pool_utilization",
    "db_connection_wait_ms",
    "db_connections_active",
    "consumer_lag",
    "cache_errors",
    "queue_depth",
]


def _deps(ctx: ToolContext) -> ToolDeps:
    deps = ctx.deps
    assert isinstance(deps, ToolDeps)
    return deps


# ----------------------------------------------------------------------------- handlers
async def search_logs(ctx: ToolContext, a: SearchLogsIn) -> SearchLogsOut:
    q = LogQuery(
        tenant_id=ctx.tenant_id,
        start=a.start,
        end=a.end,
        services=a.services,
        min_severity=a.min_severity,
        text=a.text,
        trace_id=a.trace_id,
        limit=a.limit + 1,
    )
    events = await _deps(ctx).gateway.logs.search_logs(q)
    return SearchLogsOut(events=events[: a.limit], truncated=len(events) > a.limit)


async def get_log_patterns(ctx: ToolContext, a: LogPatternsIn) -> LogPatternsOut:
    gw = _deps(ctx).gateway
    base = await gw.logs.search_logs(
        LogQuery(
            tenant_id=ctx.tenant_id,
            start=a.baseline_start,
            end=a.baseline_end,
            services=a.services,
            min_severity=a.min_severity,
            limit=20000,
        )
    )
    inc = await gw.logs.search_logs(
        LogQuery(
            tenant_id=ctx.tenant_id,
            start=a.start,
            end=a.end,
            services=a.services,
            min_severity=a.min_severity,
            limit=20000,
        )
    )
    base, inc = dedupe(base), dedupe(inc)
    analyzer = LogPatternAnalyzer()
    analyzer.mine(base + inc)
    deltas = compare_windows(
        analyzer.stats(base),
        analyzer.stats(inc),
        (a.baseline_end - a.baseline_start).total_seconds(),
        (a.end - a.start).total_seconds(),
    )
    known = _deps(ctx).known_services
    by_id = {e.event_id: e for e in inc}
    out = []
    for d in deltas[: a.top]:
        sample_msgs = " ".join(by_id[i].message for i in d.stats.sample_event_ids if i in by_id)
        out.append(
            PatternOut(
                template_id=d.stats.template_id,
                template=d.stats.template[:500],
                incident_count=d.incident_count,
                baseline_count=d.baseline_count,
                rate_ratio=round(d.rate_ratio, 2),
                novel=d.novel,
                max_severity=d.stats.max_severity,
                services=dict(d.stats.services.most_common(10)),
                tags=sorted(tags_for(d.stats.template + " " + sample_msgs)),
                dependency=referenced_dependency(sample_msgs, known) if known else None,
                first_seen=burst_onset(d.stats),
                sample_event_ids=d.stats.sample_event_ids,
            )
        )
    return LogPatternsOut(patterns=out, incident_events=len(inc), baseline_events=len(base))


async def query_metrics(ctx: ToolContext, a: QueryMetricsIn) -> QueryMetricsOut:
    pts = await _deps(ctx).gateway.metrics.query_metric(ctx.tenant_id, a.name, a.start, a.end, a.service)
    if len(pts) > a.max_points:
        step = len(pts) / a.max_points
        pts = [pts[int(i * step)] for i in range(a.max_points)]
    return QueryMetricsOut(points=pts)


async def get_metric_anomalies(ctx: ToolContext, a: MetricAnomaliesIn) -> MetricAnomaliesOut:
    gw = _deps(ctx).gateway
    services: list[str | None] = list(a.services) if a.services else [None]
    checks: list[MetricCheck] = []
    for svc in services:
        available = {n for n, s in await gw.metrics.list_series(ctx.tenant_id, a.baseline_start, a.end, svc)}
        names = [m for m in (a.metrics or DEFAULT_METRICS) if m in available]
        for name in names:
            base = await gw.metrics.query_metric(ctx.tenant_id, name, a.baseline_start, a.baseline_end, svc)
            inc = await gw.metrics.query_metric(ctx.tenant_id, name, a.start, a.end, svc)
            if not inc:
                continue
            anomaly = analyze_metric(name, svc, base, inc)
            if anomaly:
                checks.append(
                    MetricCheck(
                        name=name,
                        service=svc,
                        anomalous=True,
                        baseline_mean=anomaly.baseline_mean,
                        incident_mean=anomaly.incident_mean,
                        incident_max=anomaly.incident_max,
                        robust_z=anomaly.robust_z,
                        onset=anomaly.onset,
                        trend_slope_per_min=anomaly.trend_slope_per_min,
                        trend_r2=anomaly.trend_r2,
                        threshold_breach=anomaly.threshold_breach,
                        direction=anomaly.direction,
                        score=anomaly.score,
                        points=anomaly.points,
                    )
                )
            else:
                vals = [p.value for p in inc]
                checks.append(
                    MetricCheck(
                        name=name,
                        service=svc,
                        anomalous=False,
                        baseline_mean=round(sum(p.value for p in base) / len(base), 4) if base else None,
                        incident_mean=round(sum(vals) / len(vals), 4),
                        incident_max=max(vals),
                        points=len(inc),
                    )
                )
    return MetricAnomaliesOut(checks=checks)


async def get_trace(ctx: ToolContext, a: GetTraceIn) -> GetTraceOut:
    spans = await _deps(ctx).gateway.traces.get_trace(ctx.tenant_id, a.trace_id.lower())
    if not spans:
        raise ToolError("get_trace", f"trace {a.trace_id} not found", code="not_found")
    s = summarize_trace(spans)
    return GetTraceOut(
        spans=spans,
        call_path=s.call_path,
        deepest_failure_service=s.deepest_failure.service if s.deepest_failure else None,
        earliest_failure_service=s.earliest_failure.service if s.earliest_failure else None,
    )


async def _window_spans(ctx: ToolContext, start: datetime, end: datetime, limit: int) -> list[Span]:
    """Spans of a window. When it holds more than ``limit``, read equal time slices instead of only its start."""
    traces = _deps(ctx).gateway.traces
    spans = await traces.find_spans(ctx.tenant_id, start, end, limit=limit)
    if len(spans) < limit:
        return spans
    slices = 8
    step = (end - start) / slices
    out: dict[tuple[str, str], Span] = {}
    for i in range(slices):
        part = await traces.find_spans(
            ctx.tenant_id, start + i * step, start + (i + 1) * step, limit=limit // slices
        )
        out.update({(s.trace_id, s.span_id): s for s in part})
    return list(out.values())


async def analyze_traces(ctx: ToolContext, a: TraceAnalysisIn) -> TraceAnalysisOut:
    gw = _deps(ctx).gateway
    err_spans = await gw.traces.find_spans(ctx.tenant_id, a.start, a.end, errors_only=True, limit=5000)
    trace_ids = list(dict.fromkeys(s.trace_id for s in err_spans))[: a.max_traces]
    spans: list[Span] = []
    for tid in trace_ids:
        spans += await gw.traces.get_trace(ctx.tenant_id, tid)
    deps = _deps(ctx)
    sample = await _window_spans(ctx, a.start, a.end, deps.max_trace_spans)
    base = await _window_spans(ctx, a.baseline_start, a.baseline_end, deps.max_trace_spans)
    analysis = analyze_spans(spans, base)
    latency = analyze_spans(sample, base)
    return TraceAnalysisOut(
        traces_analyzed=analysis.traces_analyzed,
        failed_traces=analysis.failed_traces,
        origin_failures=dict(analysis.origin_failures),
        origin_messages={k: dict(v.most_common(3)) for k, v in analysis.origin_messages.items()},
        slow_services=latency.slow_services,
        error_edges=[(a_, b, n) for (a_, b), n in analysis.error_edges.most_common(20)],
        propagation_paths=[(list(p), n) for p, n in analysis.propagation.most_common(10)],
        sample_traces={k: v for k, v in analysis.sample_traces.items()},
        call_findings=analyze_calls(sample, base)[:40] if deps.call_path_analysis else [],
    )


async def get_service_topology(ctx: ToolContext, a: TopologyIn) -> TopologyOut:
    deps = _deps(ctx)
    spans = await _window_spans(ctx, a.start, a.end, max(5000, deps.max_trace_spans))
    observed = analyze_spans(spans).edges
    graph = ServiceGraph(deps.static_topology)
    for caller, callee in observed:
        graph.add(caller, callee)
    return TopologyOut(
        edges=sorted({(c, d) for c, ds in graph.down.items() for d in ds}),
        observed_edges=[(c, d, n) for (c, d), n in observed.most_common()],
    )


async def get_deployment_history(ctx: ToolContext, a: DeploymentHistoryIn) -> DeploymentHistoryOut:
    return DeploymentHistoryOut(
        changes=await _deps(ctx).gateway.changes.get_changes(ctx.tenant_id, a.start, a.end, a.service)
    )


async def search_historical_incidents(ctx: ToolContext, a: HistoricalSearchIn) -> HistoricalSearchOut:
    kb = _deps(ctx).knowledge
    return HistoricalSearchOut(
        incidents=await kb.search_incidents(ctx.tenant_id, a.query, a.k, a.services) if kb else []
    )


async def search_runbooks(ctx: ToolContext, a: RunbookSearchIn) -> RunbookSearchOut:
    kb = _deps(ctx).knowledge
    return RunbookSearchOut(
        chunks=await kb.search_runbooks(
            ctx.tenant_id, a.query, a.k, a.services, include_admin=ctx.role == "admin"
        )
        if kb
        else []
    )


async def _network(ctx: ToolContext, a: NetworkQueryIn, sources: list[str]) -> NetworkQueryOut:
    q = LogQuery(
        tenant_id=ctx.tenant_id,
        start=a.start,
        end=a.end,
        sources=sources,
        ips=a.ips,
        limit=a.limit,
        event_types=[
            EventType.NETWORK_CONNECTION,
            EventType.DNS,
            EventType.HTTP_REQUEST,
            EventType.TLS,
            EventType.IDS_ALERT,
            EventType.NOTICE,
            EventType.AUTH,
        ],
    )
    events = await _deps(ctx).gateway.logs.search_logs(q)
    findings = analyze_network(events)
    return NetworkQueryOut(
        events_scanned=len(events),
        findings=[
            NetworkFindingOut(
                kind=f.kind,
                confirmed=f.confirmed,
                summary=f.summary,
                src=f.src,
                dst=f.dst,
                score=f.score,
                event_ids=f.event_ids,
                data=dict(f.data),
                first_seen=f.first_seen if isinstance(f.first_seen, datetime) else None,
            )
            for f in findings
        ],
        cross_sensor_flows=len(correlate_by_community_id(events)),
        sample_events=[e for e in events if e.event_type in (EventType.IDS_ALERT, EventType.NOTICE)][:20],
    )


async def query_zeek_events(ctx: ToolContext, a: NetworkQueryIn) -> NetworkQueryOut:
    return await _network(ctx, a, ["zeek"])


async def query_suricata_alerts(ctx: ToolContext, a: NetworkQueryIn) -> NetworkQueryOut:
    return await _network(ctx, a, ["suricata"])


async def create_incident(ctx: ToolContext, a: CreateIncidentIn) -> CreateIncidentOut:
    fn = _deps(ctx).create_incident
    if fn is None:
        raise ToolError("create_incident", "incident persistence not configured", code="unavailable")
    return CreateIncidentOut(incident_id=await fn(ctx.tenant_id, a))


async def generate_remediation_plan(ctx: ToolContext, a: RemediationPlanIn) -> RemediationPlan:
    fn = _deps(ctx).plan_remediation
    if fn is None:
        raise ToolError("generate_remediation_plan", "remediation planner not configured", code="unavailable")
    return fn(a.hypothesis, a.runbook_refs, ctx.investigation_id or "")


async def verify_recovery(ctx: ToolContext, a: VerifyRecoveryIn) -> VerificationResult:
    fn = _deps(ctx).verify
    if fn is None:
        raise ToolError("verify_recovery", "verifier not configured", code="unavailable")
    return await fn(ctx, a)


def build_registry(audit: Any) -> ToolRegistry:
    reg = ToolRegistry(audit)
    for spec in [
        ToolSpec(
            "search_logs",
            "Search normalised logs in a time window (filters: services, severity, text, trace).",
            SearchLogsIn,
            SearchLogsOut,
            search_logs,
        ),
        ToolSpec(
            "get_log_patterns",
            "Mine Drain3 templates and compare incident vs baseline frequency; flags novel patterns.",
            LogPatternsIn,
            LogPatternsOut,
            get_log_patterns,
            timeout_s=40,
        ),
        ToolSpec(
            "query_metrics",
            "Fetch a metric series for a service.",
            QueryMetricsIn,
            QueryMetricsOut,
            query_metrics,
        ),
        ToolSpec(
            "get_metric_anomalies",
            "Baseline-vs-incident anomaly checks for service metrics (deterministic).",
            MetricAnomaliesIn,
            MetricAnomaliesOut,
            get_metric_anomalies,
            timeout_s=40,
        ),
        ToolSpec(
            "get_trace",
            "Retrieve a distributed trace with its call path and failure origin.",
            GetTraceIn,
            GetTraceOut,
            get_trace,
        ),
        ToolSpec(
            "analyze_traces",
            "Aggregate failed/slow spans, failure origins and propagation paths in a window.",
            TraceAnalysisIn,
            TraceAnalysisOut,
            analyze_traces,
            timeout_s=40,
        ),
        ToolSpec(
            "get_service_topology",
            "Service dependency graph from declared topology and observed spans.",
            TopologyIn,
            TopologyOut,
            get_service_topology,
        ),
        ToolSpec(
            "get_deployment_history",
            "Deployment/config/feature-flag changes in a window.",
            DeploymentHistoryIn,
            DeploymentHistoryOut,
            get_deployment_history,
        ),
        ToolSpec(
            "search_historical_incidents",
            "Hybrid search over past incidents and postmortems.",
            HistoricalSearchIn,
            HistoricalSearchOut,
            search_historical_incidents,
        ),
        ToolSpec(
            "search_runbooks",
            "Hybrid search over runbooks with source attribution.",
            RunbookSearchIn,
            RunbookSearchOut,
            search_runbooks,
        ),
        ToolSpec(
            "query_zeek_events",
            "Analyse Zeek conn/dns/http/ssl/notice events in a window.",
            NetworkQueryIn,
            NetworkQueryOut,
            query_zeek_events,
            timeout_s=40,
        ),
        ToolSpec(
            "query_suricata_alerts",
            "Analyse Suricata eve.json alerts and flows in a window.",
            NetworkQueryIn,
            NetworkQueryOut,
            query_suricata_alerts,
            timeout_s=40,
        ),
        ToolSpec(
            "create_incident",
            "Create an incident record.",
            CreateIncidentIn,
            CreateIncidentOut,
            create_incident,
            min_role="user",
            read_only=False,
        ),
        ToolSpec(
            "generate_remediation_plan",
            "Produce an allowlisted remediation plan for a hypothesis (no execution).",
            RemediationPlanIn,
            RemediationPlan,
            generate_remediation_plan,
        ),
        ToolSpec(
            "verify_recovery",
            "Compare before/after telemetry to verify recovery.",
            VerifyRecoveryIn,
            VerificationResult,
            verify_recovery,
            timeout_s=40,
        ),
    ]:
        reg.register(spec)
    return reg
