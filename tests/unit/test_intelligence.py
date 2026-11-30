from __future__ import annotations

from datetime import UTC, datetime, timedelta

from nexus.domain.investigation import (
    EvidenceSignal,
    HypothesisStatus,
    IncidentCategory,
    RootCauseHypothesis,
    TelemetryEvidence,
)
from nexus.domain.telemetry import CanonicalEvent, EventType, MetricPoint, Severity, Span, SpanStatus
from nexus.intelligence.causal_analysis import generate_hypotheses, validate_references
from nexus.intelligence.log_patterns import LogPatternAnalyzer, compare_windows, group_errors
from nexus.intelligence.metrics_analysis import analyze_metric, linear_trend
from nexus.intelligence.network_analysis import (
    analyze_auth,
    analyze_dns,
    analyze_lateral,
    analyze_scans,
    shannon_entropy,
)
from nexus.intelligence.signatures import referenced_dependency, tags_for
from nexus.intelligence.topology import ServiceGraph
from nexus.intelligence.traces_analysis import analyze_spans, summarize_trace

T0 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)


def _ev(i: int, msg: str, svc: str = "api", sev: Severity = Severity.ERROR) -> CanonicalEvent:
    return CanonicalEvent(
        timestamp=T0 + timedelta(seconds=i), source="t", service=svc, severity=sev, message=msg
    )


def test_drain_templates_novelty_and_grouping():
    base = [_ev(i, f"request {i} ok in {i}ms", sev=Severity.INFO) for i in range(50)]
    inc = [_ev(100 + i, f"connection pool exhausted after {i}ms (active=50/50)") for i in range(30)]
    a = LogPatternAnalyzer()
    a.mine(base + inc)
    deltas = compare_windows(a.stats(base), a.stats(inc), 50, 30)
    assert deltas[0].novel and deltas[0].incident_count == 30 and "<NUM>" in deltas[0].stats.template
    groups = group_errors(inc)
    assert len(groups) == 1 and len(next(iter(groups.values()))) == 30


def test_signatures_and_dependency_extraction():
    assert "db_pool" in tags_for("HikariPool-1 - Connection is not available, request timed out")
    assert {"cache", "conn_refused"} <= tags_for(
        "redis: dial tcp valkey-cart:6379: connect: connection refused"
    )
    assert "oom" in tags_for("container killed OOMKilled exit code 137")
    assert (
        referenced_dependency("rpc error: code = Unavailable desc = payment: connection refused", {"payment"})
        == "payment"
    )
    assert referenced_dependency("dial tcp valkey-cart:6379: refused", {"valkey-cart"}) == "valkey-cart"
    assert referenced_dependency("something else", {"payment"}) is None


def _series(name: str, values: list[float], start: datetime = T0) -> list[MetricPoint]:
    return [
        MetricPoint(name=name, timestamp=start + timedelta(seconds=20 * i), value=v, service="s")
        for i, v in enumerate(values)
    ]


def test_metric_spike_detected_with_onset_and_normal_not_flagged():
    base = _series("error_rate", [0.01, 0.012, 0.009, 0.011] * 10)
    inc_start = T0 + timedelta(minutes=20)
    inc = _series("error_rate", [0.01] * 10 + [0.4] * 20, inc_start)
    a = analyze_metric("error_rate", "s", base, inc)
    assert a is not None and a.threshold_breach and a.onset == inc_start + timedelta(seconds=200)
    assert analyze_metric("error_rate", "s", base, _series("error_rate", [0.011] * 30, inc_start)) is None


def test_metric_trend_detects_leak_and_lower_is_worse():
    leak = _series("memory_bytes", [200e6 + i * 20e6 for i in range(30)])
    slope, r2 = linear_trend(leak)
    assert slope > 0 and r2 > 0.99
    base = _series("availability", [1.0] * 30)
    down = analyze_metric("availability", "s", base, _series("availability", [1.0] * 5 + [0.0] * 25))
    assert down is not None and down.direction == "down" and down.threshold_breach


def _span(
    tid: str, sid: str, parent: str | None, svc: str, ms: int, err: bool = False, msg: str = ""
) -> Span:
    return Span(
        trace_id=tid,
        span_id=sid,
        parent_span_id=parent,
        service=svc,
        name="op",
        start=T0,
        end=T0 + timedelta(milliseconds=ms),
        status=SpanStatus.ERROR if err else SpanStatus.OK,
        status_message=msg or None,
    )


def test_trace_deepest_failure_and_propagation():
    spans = [
        _span("t1", "a", None, "frontend", 50, True),
        _span("t1", "b", "a", "checkout", 40, True),
        _span("t1", "c", "b", "payment", 10, True, "connection refused"),
        _span("t1", "d", "b", "cart", 5),
    ]
    s = summarize_trace(spans)
    assert s.deepest_failure.service == "payment" and s.call_path == ["frontend", "checkout", "payment"]
    analysis = analyze_spans(spans * 1)
    assert analysis.origin_failures["payment"] == 1 and ("checkout", "payment") in analysis.error_edges


def test_topology_upstream_detection():
    g = ServiceGraph([("frontend", "checkout"), ("checkout", "payment"), ("frontend", "ad")])
    assert g.dependencies("frontend") == {"checkout", "payment", "ad"}
    assert g.dependents("payment") == {"checkout", "frontend"}
    assert g.most_upstream_failure({"frontend", "checkout", "payment"}) == ["payment"]


def _net(i: int, **kw) -> CanonicalEvent:
    return CanonicalEvent(timestamp=T0 + timedelta(seconds=i), source="zeek", **kw)


def test_network_detectors():
    dns = [
        _net(
            i,
            event_type=EventType.DNS,
            src_ip="10.0.0.5",
            attributes={"query": f"{i:040x}{i}.evil.net", "qtype": "TXT"},
        )
        for i in range(60)
    ]
    dns += [
        _net(i, event_type=EventType.DNS, src_ip="10.0.0.6", attributes={"query": "www.google.com"})
        for i in range(60)
    ]
    f = analyze_dns(dns)
    assert len(f) == 1 and f[0].src == "10.0.0.5" and not f[0].confirmed
    scans = [
        _net(
            i,
            event_type=EventType.NETWORK_CONNECTION,
            src_ip="203.0.113.9",
            dst_ip="10.0.0.1",
            dst_port=i,
            attributes={"conn_state": "REJ"},
        )
        for i in range(1, 60)
    ]
    assert analyze_scans(scans)[0].src == "203.0.113.9"
    auth = [
        _net(
            i,
            event_type=EventType.HTTP_REQUEST,
            src_ip="198.51.100.1",
            dst_ip="10.0.0.1",
            attributes={"uri": "/login", "status_code": 401},
        )
        for i in range(20)
    ]
    auth.append(
        _net(
            30,
            event_type=EventType.HTTP_REQUEST,
            src_ip="198.51.100.1",
            dst_ip="10.0.0.1",
            attributes={"uri": "/login", "status_code": 200},
        )
    )
    bf = analyze_auth(auth)[0]
    assert bf.data["failures"] == 20 and bf.data["successes_after"] == 1
    lat = [
        _net(
            i,
            event_type=EventType.NETWORK_CONNECTION,
            src_ip="10.0.2.20",
            dst_ip=f"10.0.2.{30 + i}",
            dst_port=445,
            attributes={"conn_state": "SF"},
        )
        for i in range(8)
    ]
    assert analyze_lateral(lat)[0].src == "10.0.2.20"
    assert shannon_entropy("aaaa") == 0 and shannon_entropy("abcd") == 2


def _e(
    tags: list[str], svc: str | None = None, signal: EvidenceSignal = EvidenceSignal.METRIC, **data
) -> TelemetryEvidence:
    return TelemetryEvidence(
        signal=signal,
        agent="t",
        summary=f"{tags}{svc}{data}",
        service=svc,
        tags=tags,
        data=data,
        timestamp=T0,
    )


def test_hypotheses_prefer_upstream_cause_and_record_contradictions():
    g = ServiceGraph([("frontend", "catalog"), ("catalog", "postgres")])
    evs = [
        _e(["log:sig:db_pool", "log:error_spike"], "catalog", EvidenceSignal.LOG),
        _e(["metric:db_pool_utilization:anomalous", "metric:db_pool_utilization:threshold"], "catalog"),
        _e(["metric:error_rate:anomalous"], "catalog"),
        _e(["metric:error_rate:anomalous"], "frontend"),
        _e(["trace:origin"], "catalog", EvidenceSignal.TRACE),
        # a deploy to an unaffected service must be contradicted by its normal error rate
        _e(["change:deployment", "change:deployment:precedes"], "ad", EvidenceSignal.CHANGE),
        _e(["metric:error_rate:normal"], "ad"),
    ]
    evidence = {e.evidence_id: e for e in evs}
    hyps, _ = generate_hypotheses(evidence, g)
    top = hyps[0]
    assert (top.category, top.component) == (IncidentCategory.DB_CONNECTION_EXHAUSTION, "catalog")
    assert "frontend" in top.symptoms
    deploy = next(h for h in hyps if h.category == IncidentCategory.DEPLOYMENT_REGRESSION)
    assert deploy.status == HypothesisStatus.REJECTED and deploy.contradicting_evidence
    for h in hyps:
        assert set(h.supporting_evidence + h.contradicting_evidence) <= set(evidence)


def test_unclassified_failure_origin_yields_low_confidence_unknown_hypothesis():
    """Errors localised to a service with no known failure mode (e.g. a feature-flagged application error)."""
    g = ServiceGraph([("frontend", "checkout"), ("checkout", "payment")])
    evs = [
        _e(["trace:origin"], "payment", EvidenceSignal.TRACE),
        _e(["log:novel"], "payment", EvidenceSignal.LOG),
        _e(["metric:error_rate:anomalous"], "checkout"),
        _e(["metric:error_rate:anomalous"], "frontend"),
    ]
    hyps, _ = generate_hypotheses({e.evidence_id: e for e in evs}, g)
    top = hyps[0]
    assert (top.category, top.component) == (IncidentCategory.UNKNOWN, "payment")
    assert top.confidence.value == "low" and top.status != HypothesisStatus.REJECTED
    assert set(top.symptoms) == {"checkout", "frontend"}
    # no fallback for a component a specific rule already explains
    evs.append(_e(["metric:availability:anomalous"], "payment"))
    hyps, _ = generate_hypotheses({e.evidence_id: e for e in evs}, g)
    assert hyps[0].category == IncidentCategory.SERVICE_CRASH
    assert not any(h.category == IncidentCategory.UNKNOWN for h in hyps)


def test_reference_validation_drops_fabricated_ids():
    ev = _e(["x"], "a")
    h = RootCauseHypothesis(
        hypothesis_id="h",
        category=IncidentCategory.UNKNOWN,
        description="d",
        supporting_evidence=[ev.evidence_id, "ev_fake"],
        contradicting_evidence=["ev_fake2"],
    )
    out = validate_references(h, {ev.evidence_id: ev})
    assert out.valid_supporting == [ev.evidence_id] and set(out.dropped_references) == {"ev_fake", "ev_fake2"}
