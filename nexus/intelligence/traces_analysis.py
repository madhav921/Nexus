"""Distributed trace analysis: span trees, failed/slow spans, dependency extraction, propagation paths.

The earliest failing span in a request is reported as the *earliest observed failure*, which is evidence
for — not proof of — the initiating cause.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

import numpy as np

from nexus.domain.telemetry import Span, SpanStatus


@dataclass
class TraceSummary:
    trace_id: str
    root_service: str | None
    services: list[str]
    failed_spans: list[Span]
    deepest_failure: (
        Span | None
    )  # failing span with no failing children = where the error originated in this call tree
    earliest_failure: Span | None
    call_path: list[str]
    duration_ms: float


@dataclass
class TraceAnalysis:
    edges: Counter[tuple[str, str]] = field(default_factory=Counter)
    error_edges: Counter[tuple[str, str]] = field(default_factory=Counter)
    origin_failures: Counter[str] = field(default_factory=Counter)  # service -> count of deepest failures
    origin_messages: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    slow_services: dict[str, dict[str, float]] = field(default_factory=dict)
    sample_traces: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    propagation: Counter[tuple[str, ...]] = field(default_factory=Counter)
    traces_analyzed: int = 0
    failed_traces: int = 0


def summarize_trace(spans: list[Span]) -> TraceSummary:
    by_id = {s.span_id: s for s in spans}
    children: dict[str | None, list[Span]] = defaultdict(list)
    for s in spans:
        children[s.parent_span_id if s.parent_span_id in by_id else None].append(s)
    roots = children.get(None, [])
    root = min(roots, key=lambda s: s.start) if roots else None
    failed = [s for s in spans if s.status == SpanStatus.ERROR]
    deepest = None
    for s in sorted(failed, key=lambda s: s.start):
        if not any(c.status == SpanStatus.ERROR for c in children.get(s.span_id, [])):
            deepest = s
            break
    path: list[str] = []
    cur = deepest
    while cur is not None:
        if not path or path[-1] != cur.service:
            path.append(cur.service)
        cur = by_id.get(cur.parent_span_id) if cur.parent_span_id else None
    path.reverse()
    duration = max((s.end for s in spans), default=None)
    start = min((s.start for s in spans), default=None)
    return TraceSummary(
        trace_id=spans[0].trace_id if spans else "",
        root_service=root.service if root else None,
        services=sorted({s.service for s in spans}),
        failed_spans=failed,
        deepest_failure=deepest,
        earliest_failure=min(failed, key=lambda s: s.start) if failed else None,
        call_path=path,
        duration_ms=(duration - start).total_seconds() * 1000 if duration and start else 0.0,
    )


def service_edges(spans: list[Span]) -> list[tuple[str, str, bool]]:
    """(caller, callee, error) edges from parent/child spans that cross service boundaries, plus peer.service."""
    by_id = {s.span_id: s for s in spans}
    out = []
    for s in spans:
        parent = by_id.get(s.parent_span_id or "")
        if parent and parent.service != s.service:
            out.append((parent.service, s.service, s.status == SpanStatus.ERROR))
        if s.peer_service and s.peer_service != s.service:
            out.append((s.service, s.peer_service, s.status == SpanStatus.ERROR))
    return out


def analyze_spans(
    spans: list[Span], baseline_spans: list[Span] | None = None, slow_factor: float = 3.0
) -> TraceAnalysis:
    result = TraceAnalysis()
    by_trace: dict[str, list[Span]] = defaultdict(list)
    for s in spans:
        by_trace[s.trace_id].append(s)
    for trace_id, tspans in by_trace.items():
        result.traces_analyzed += 1
        for caller, callee, err in service_edges(tspans):
            result.edges[(caller, callee)] += 1
            if err:
                result.error_edges[(caller, callee)] += 1
        summary = summarize_trace(tspans)
        if summary.deepest_failure is not None:
            result.failed_traces += 1
            svc = summary.deepest_failure.service
            result.origin_failures[svc] += 1
            result.origin_messages[svc][
                (summary.deepest_failure.status_message or summary.deepest_failure.name)[:160]
            ] += 1
            if len(result.sample_traces[svc]) < 5:
                result.sample_traces[svc].append(trace_id)
            if summary.call_path:
                result.propagation[tuple(summary.call_path)] += 1
    # latency per service vs baseline (self-time is approximated by span duration)
    base = defaultdict(list)
    for s in baseline_spans or []:
        base[s.service].append(s.duration_ms)
    cur = defaultdict(list)
    for s in spans:
        cur[s.service].append(s.duration_ms)
    for svc, durs in cur.items():
        p95 = float(np.percentile(durs, 95))
        b = base.get(svc)
        b95 = float(np.percentile(b, 95)) if b else None
        if b95 and p95 > slow_factor * b95 and p95 - b95 > 50:
            result.slow_services[svc] = {
                "p95_ms": round(p95, 1),
                "baseline_p95_ms": round(b95, 1),
                "ratio": round(p95 / b95, 2),
            }
    return result
