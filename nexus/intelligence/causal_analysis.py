"""Evidence-driven root-cause hypothesis generation, contradiction detection and causal ranking.

How it works
------------
1. Specialist agents emit ``TelemetryEvidence`` items carrying machine-readable ``tags``
   (e.g. ``log:sig:db_pool``, ``metric:availability:anomalous``, ``metric:cpu_utilization:normal``).
2. Each rule below describes what evidence would support or contradict a root-cause category for a
   component. Rules are generic (they reason about signal types, not specific services).
3. Candidates are scored from the evidence that actually exists; every hypothesis references real
   evidence IDs. Unsatisfied clauses become ``missing_evidence``.
4. Topology and temporal ordering adjust the ranking: a failing service whose own dependency failed
   first is likely a *symptom*. This is correlation-based reasoning and is labelled as such — nothing
   here constitutes causal proof; only post-remediation verification upgrades a finding.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from nexus.domain.investigation import (
    SECURITY_CATEGORIES,
    ConfidenceLevel,
    FindingKind,
    HypothesisEvaluation,
    HypothesisStatus,
    IncidentCategory,
    RootCauseHypothesis,
    TelemetryEvidence,
)
from nexus.intelligence.topology import ServiceGraph

C = IncidentCategory


@dataclass(frozen=True)
class Clause:
    tag: str
    weight: float
    scope: str = (
        "self"  # self | ref (evidence names component as failing dependency) | caller | callee | host | any
    )
    contra: bool = False
    label: str = ""
    unless: str = ""  # a contradiction is void when the component also has this tag


@dataclass(frozen=True)
class Rule:
    category: IncidentCategory
    clauses: tuple[Clause, ...]
    required: tuple[str, ...]  # at least one of these tags (on matching scope) must be present
    description: str
    next_action: str


def S(tag: str, w: float, scope: str = "self", label: str = "") -> Clause:
    return Clause(tag, w, scope, False, label or tag)


def X(tag: str, w: float, scope: str = "self", label: str = "", unless: str = "") -> Clause:
    return Clause(tag, w, scope, True, label or tag, unless)


RULES: list[Rule] = [
    Rule(
        C.DB_CONNECTION_EXHAUSTION,
        (
            S("log:sig:db_pool", 3, label="connection-pool exhaustion errors in logs"),
            S("metric:db_pool_utilization:anomalous", 2.5, label="DB pool utilisation anomaly"),
            S("metric:db_pool_utilization:threshold", 1, label="DB pool at capacity"),
            S("metric:db_connection_wait_ms:anomalous", 1.5, label="connection wait time anomaly"),
            S("metric:db_connections_active:anomalous", 1),
            S("trace:origin", 1, label="traces show errors originating in this service"),
            S("metric:latency_p99_ms:anomalous", 0.5),
            X("metric:db_pool_utilization:normal", 3, label="DB pool utilisation normal"),
            X("trace:link_slow:dominant", 3, label="slow calls to the database keep connections busy"),
        ),
        ("log:sig:db_pool", "metric:db_pool_utilization:anomalous"),
        "Database connection pool of {c} is exhausted; requests fail or block waiting for a connection.",
        "Check active DB sessions/slow queries; consider raising the pool size or fixing leaked connections.",
    ),
    Rule(
        C.DEPLOYMENT_REGRESSION,
        (
            S("change:deployment:precedes", 3, label="deployment to this service shortly before onset"),
            S("change:deployment:precedes_far", 1.2),
            S("log:novel", 1.5, label="new error patterns absent from baseline"),
            S("log:sig:null_ref", 1.5),
            S("trace:origin", 2, label="traces show errors originating in this service"),
            S("metric:error_rate:anomalous", 1),
            X("metric:error_rate:normal", 3.5, label="error rate normal for the deployed service"),
            X("change:deployment:after_onset", 2, label="deployment happened after symptoms began"),
        ),
        ("change:deployment:precedes", "change:deployment:precedes_far"),
        "Deployment of {c} introduced a regression that causes request failures.",
        "Diff the release against the previous version and roll back if errors are confined to the new version.",
    ),
    Rule(
        C.SERVICE_CRASH,
        (
            S("metric:availability:anomalous", 3, label="availability drop"),
            S("metric:restarts:anomalous", 2, label="restarts"),
            S("log:sig:crash", 2.5, label="crash/panic logs"),
            S(
                "log:sig:conn_refused",
                2,
                scope="ref",
                label="callers report connection refused to this service",
            ),
            S("trace:origin", 1.5),
            S("trace:unanswered", 2, scope="caller", label="callers get no answer from a dependency"),
            X(
                "metric:availability:normal",
                3,
                label="availability normal",
                unless="metric:restarts:anomalous",  # a quick restart barely moves availability
            ),
        ),
        ("metric:availability:anomalous", "log:sig:crash", "metric:restarts:anomalous"),
        "{c} is crashing or unavailable; dependent services fail when calling it.",
        "Inspect container exit codes and crash logs; restart and check for crash loops.",
    ),
    Rule(
        C.DEPENDENCY_TIMEOUT,
        (
            S("trace:slow", 3, label="spans in this service are much slower than baseline"),
            S("trace:self_slow", 3, label="time is lost inside this service, not in its dependencies"),
            S("trace:self_slow:dominant", 2, label="largest latency increase in the system"),
            S("metric:latency_p99_ms:anomalous", 1.5, label="p99 latency anomaly"),
            S("log:sig:timeout", 2.5, scope="ref", label="callers time out calling this service"),
            S("trace:origin", 1),
            X("metric:latency_p99_ms:normal", 2, label="latency normal"),
            X(
                "metric:cpu_utilization:threshold",
                2,
                label="CPU saturation of the same service explains the latency",
            ),
            X("log:sig:oom", 1.5, label="memory exhaustion of the same service explains the latency"),
            X("metric:restarts:anomalous", 3, label="a restart of the same service explains the latency"),
        ),
        ("trace:slow", "trace:self_slow", "log:sig:timeout"),
        "{c} became slow; callers hit deadlines/timeouts.",
        "Profile {c} (slow downstream, lock contention, resource limits); scale out or restart if degraded.",
    ),
    Rule(
        C.MEMORY_LEAK,
        (
            S("metric:memory_bytes:trend_up", 3, label="steady memory growth"),
            S("metric:memory_bytes:anomalous", 1.5),
            S("log:sig:oom", 3, label="out-of-memory errors / OOM kills"),
            S("metric:restarts:anomalous", 1),
            X("metric:memory_bytes:normal", 3, label="memory flat"),
        ),
        ("metric:memory_bytes:trend_up", "log:sig:oom"),
        "{c} leaks memory until it hits its limit and is OOM-killed.",
        "Capture a heap profile; restart as mitigation and roll back the change that introduced the growth.",
    ),
    Rule(
        C.CPU_SATURATION,
        (
            S("metric:cpu_utilization:threshold", 3, label="CPU above saturation threshold"),
            S("metric:cpu_utilization:anomalous", 1.5),
            S("log:sig:saturation", 2, label="worker/queue saturation logs"),
            S("metric:latency_p99_ms:anomalous", 1),
            X("metric:cpu_utilization:normal", 3, label="CPU normal"),
            X("metric:restarts:anomalous", 4, label="restarted: start-up explains the CPU use"),
        ),
        ("metric:cpu_utilization:threshold", "metric:cpu_utilization:anomalous"),
        "{c} is CPU-saturated; requests queue and time out.",
        "Identify hot paths/traffic source; scale out {c}.",
    ),
    Rule(
        C.CACHE_FAILURE,
        (
            S("log:sig:cache", 3, scope="ref", label="clients log cache connection errors naming this node"),
            S("metric:cache_errors:anomalous", 2, scope="caller", label="cache error metric on clients"),
            S("trace:origin", 2.5, label="traces show failures originating at the cache"),
            S("log:sig:conn_refused", 1, scope="ref"),
        ),
        ("log:sig:cache", "metric:cache_errors:anomalous"),
        "Cache node {c} is unavailable or erroring; clients fail on cache operations.",
        "Check cache node health/memory/persistence; restart it and confirm client reconnects.",
    ),
    Rule(
        C.QUEUE_CONSUMER_LAG,
        (
            S("metric:consumer_lag:trend_up", 3, label="consumer lag growing"),
            S("metric:consumer_lag:anomalous", 2),
            S("log:sig:queue", 2, label="consumer lag/rebalance logs"),
            X("metric:consumer_lag:normal", 3, label="consumer lag normal"),
        ),
        ("metric:consumer_lag:anomalous", "metric:consumer_lag:trend_up", "log:sig:queue"),
        "Consumer {c} cannot keep up with its queue; lag grows and downstream processing is delayed.",
        "Check consumer throughput and rebalances; restart stuck workers or add consumers.",
    ),
    Rule(
        C.CONFIG_ERROR,
        (
            S("change:config:precedes", 3, label="configuration change shortly before onset"),
            S("log:sig:config", 3, label="configuration errors in logs"),
            S("trace:origin", 1.5),
            S("metric:error_rate:anomalous", 0.5),
            X("metric:error_rate:normal", 2),
        ),
        ("log:sig:config", "change:config:precedes"),
        "A configuration change to {c} left it misconfigured.",
        "Compare the current configuration with the last known good one and revert.",
    ),
    Rule(
        C.NETWORK_FAULT,
        (
            S("trace:link_slow", 3, label="time is lost between this service and a dependency"),
            S("trace:link_slow:dominant", 2, label="largest latency increase in the system"),
            S("trace:unanswered_stall", 2.5, label="calls hang until they time out"),
            S("trace:unanswered_stall:dominant", 2),
            S("trace:caller_only_error", 4, label="errors on calls the dependency answered normally"),
            S("trace:caller_only_error:dominant", 2),
            S("trace:unanswered", 2.5, label="calls fail without reaching the dependency"),
            S("trace:unanswered:dominant", 1.5),
            X("metric:availability:anomalous", 4, scope="callee", label="the dependency itself is down"),
            X("metric:restarts:anomalous", 4, scope="callee", label="the dependency itself restarted"),
            X("metric:restarts:anomalous", 3, label="this service itself restarted"),
        ),
        ("trace:link_slow", "trace:unanswered_stall", "trace:caller_only_error", "trace:unanswered"),
        "Calls from {c} to a dependency are delayed, dropped or altered between the two services.",
        "Check the network path, proxies and service-mesh policies between {c} and the dependency.",
    ),
    Rule(
        C.APPLICATION_ERROR,
        (
            S("trace:internal_error", 3, label="requests fail inside this service while its calls succeed"),
            S("trace:internal_error:dominant", 2),
            S("log:novel", 0.5),
            S("metric:error_rate:anomalous", 0.5),
            X("trace:caller_only_error", 3, label="errors come from altered dependency responses"),
            X("trace:link_slow:dominant", 4, label="errors follow calls that time out"),
        ),
        ("trace:internal_error",),
        "{c} fails requests itself; the calls it makes succeed.",
        "Inspect the exceptions of the failing operation in {c} and its recent code changes.",
    ),
    # ---------------------------------------------------------------- security
    Rule(
        C.IDS_ALERT,
        (
            S("net:ids_alert", 4, scope="host", label="IDS signature alerts"),
            S("net:confirmed", 0.5, scope="host"),
            X("net:ids_scan_signature", 2.5, scope="host", label="alerts are scan-detection signatures"),
        ),
        ("net:ids_alert",),
        "Host {c} triggered IDS signatures (confirmed signature match; impact not yet verified).",
        "Validate exploitability of the targeted service, check for follow-on activity, block the source.",
    ),
    Rule(
        C.SUSPICIOUS_DNS,
        (S("net:suspicious_dns", 4, scope="host", label="high-entropy DNS query pattern"),),
        ("net:suspicious_dns",),
        "Host {c} shows DNS behaviour consistent with tunnelling/exfiltration (heuristic, unconfirmed).",
        "Inspect the process issuing the queries on {c}; isolate the host if not explained.",
    ),
    Rule(
        C.PORT_SCAN,
        (
            S("net:port_scan", 4, scope="host", label="many ports/hosts with failed connections"),
            S("net:ids_scan_signature", 1.5, scope="host", label="IDS scan signature"),
        ),
        ("net:port_scan",),
        "Source {c} is scanning the network (heuristic).",
        "Block the source and review exposed services.",
    ),
    Rule(
        C.BRUTE_FORCE_AUTH,
        (
            S("net:brute_force_auth", 4, scope="host", label="repeated failed logins"),
            S("net:auth_success_after_failures", 2, scope="host"),
        ),
        ("net:brute_force_auth",),
        "Source {c} is attempting credential brute force (heuristic).",
        "Block the source, enforce lockout/MFA, and reset credentials if any login succeeded.",
    ),
    Rule(
        C.LATERAL_MOVEMENT,
        (S("net:lateral_movement", 4, scope="host", label="admin-protocol fan-out"),),
        ("net:lateral_movement",),
        "Internal host {c} fans out over admin protocols — possible lateral movement (heuristic).",
        "Isolate {c} and review authentication logs on the targets.",
    ),
    Rule(
        C.C2_BEACONING,
        (S("net:c2_beaconing", 4, scope="host", label="repeated empty calls to one external endpoint"),),
        ("net:c2_beaconing",),
        "Host {c} keeps calling one external endpoint without exchanging data, like malware polling its "
        "control server (heuristic).",
        "Identify the process on {c} that owns the connection and check the endpoint; isolate {c} if unexplained.",
    ),
    Rule(
        C.TRAFFIC_FLOOD,
        (S("net:traffic_flood", 4, scope="host", label="mass of empty connections to one endpoint"),),
        ("net:traffic_flood",),
        "Host {c} is flooding one endpoint with empty connections (heuristic).",
        "Rate-limit or isolate {c}, then find what started the flood.",
    ),
    # Fallback: failures are localised to a service but match no known failure mode (e.g. an application error
    # switched on by a feature flag). Only used for components no specific rule explains, confidence capped at
    # LOW, and ranked below any specific hypothesis that has at least LOW confidence.
    Rule(
        C.UNKNOWN,
        (
            S("trace:origin", 2.5, label="traces show errors originating in this service"),
            S("log:novel", 1.5, label="new error patterns absent from baseline"),
            S("log:error_spike", 1),
            S("metric:error_rate:anomalous", 1),
            X("metric:error_rate:normal", 2, label="error rate normal"),
        ),
        ("trace:origin",),
        "Failures originate in {c}; the evidence localises the fault but does not identify its mechanism.",
        "Inspect the new error messages of {c} and its recent code, configuration and feature-flag changes.",
    ),
]

FAILURE_TAGS = {
    "trace:origin",
    "log:error_spike",
    "metric:error_rate:anomalous",
    "metric:availability:anomalous",
}


@dataclass
class EvidenceIndex:
    evidence: dict[str, TelemetryEvidence]
    by_tag_service: dict[tuple[str, str], list[TelemetryEvidence]] = field(
        default_factory=lambda: defaultdict(list)
    )
    by_tag_ref: dict[tuple[str, str], list[TelemetryEvidence]] = field(
        default_factory=lambda: defaultdict(list)
    )
    by_tag_host: dict[tuple[str, str], list[TelemetryEvidence]] = field(
        default_factory=lambda: defaultdict(list)
    )
    by_tag: dict[str, list[TelemetryEvidence]] = field(default_factory=lambda: defaultdict(list))

    @classmethod
    def build(cls, evidence: dict[str, TelemetryEvidence]) -> EvidenceIndex:
        idx = cls(evidence)
        for ev in evidence.values():
            dep = ev.data.get("dependency")
            for tag in ev.tags:
                idx.by_tag[tag].append(ev)
                if ev.service:
                    idx.by_tag_service[(tag, ev.service)].append(ev)
                if isinstance(dep, str):
                    idx.by_tag_ref[(tag, dep)].append(ev)
                if ev.host:
                    idx.by_tag_host[(tag, ev.host)].append(ev)
        return idx

    def match(self, clause: Clause, component: str, graph: ServiceGraph) -> list[TelemetryEvidence]:
        if clause.scope == "self":
            # A log line that names a failing dependency is evidence about that dependency, not about the
            # service that merely reported it (e.g. a caller echoing "payment: connection refused").
            return [
                e
                for e in self.by_tag_service.get((clause.tag, component), [])
                if not (
                    e.signal.value == "log"
                    and clause.tag.startswith("log:sig:")
                    and isinstance(e.data.get("dependency"), str)
                    and e.data["dependency"] != component
                )
            ]
        if clause.scope == "ref":
            return self.by_tag_ref.get((clause.tag, component), [])
        if clause.scope == "host":
            return self.by_tag_host.get((clause.tag, component), [])
        if clause.scope == "caller":
            callers = graph.up.get(component, set())
            return [e for c in callers for e in self.by_tag_service.get((clause.tag, c), [])]
        if clause.scope == "callee":
            callees = graph.down.get(component, set())
            return [e for c in sorted(callees) for e in self.by_tag_service.get((clause.tag, c), [])]
        return self.by_tag.get(clause.tag, [])

    def components(self) -> set[str]:
        comps: set[str] = set()
        for ev in self.evidence.values():
            if ev.service:
                comps.add(ev.service)
            if isinstance(ev.data.get("dependency"), str):
                comps.add(ev.data["dependency"])
            if ev.host and any(t.startswith("net:") for t in ev.tags):
                comps.add(ev.host)
        return comps


ONSET_TAGS = FAILURE_TAGS | {
    "metric:latency_p99_ms:anomalous",
    "metric:db_pool_utilization:anomalous",
    "metric:memory_bytes:anomalous",
    "metric:consumer_lag:anomalous",
    "metric:cpu_utilization:anomalous",
}


def service_onsets(idx: EvidenceIndex) -> dict[str, datetime]:
    """Per-service failure onset. Metric onsets (persistent baseline breaches) take precedence over log bursts."""
    metric: dict[str, datetime] = {}
    other: dict[str, datetime] = {}
    for ev in idx.evidence.values():
        if not (ev.service and ev.timestamp and ONSET_TAGS & set(ev.tags)):
            continue
        target = metric if ev.signal.value == "metric" else other
        cur = target.get(ev.service)
        target[ev.service] = ev.timestamp if cur is None or ev.timestamp < cur else cur
    return {**other, **metric}


def failing_services(idx: EvidenceIndex) -> set[str]:
    return {ev.service for ev in idx.evidence.values() if ev.service and FAILURE_TAGS & set(ev.tags)}


def _confidence(score: float, signals: int, contra: float) -> ConfidenceLevel:
    if score >= 6 and signals >= 2 and contra == 0:
        return ConfidenceLevel.HIGH
    if score >= 3.5 and signals >= 2:
        return ConfidenceLevel.MEDIUM
    if score >= 2:
        return ConfidenceLevel.LOW
    return ConfidenceLevel.INSUFFICIENT


def generate_hypotheses(
    evidence: dict[str, TelemetryEvidence],
    graph: ServiceGraph,
    historical_categories: dict[str, list[str]] | None = None,
    max_hypotheses: int = 8,
) -> tuple[list[RootCauseHypothesis], list[HypothesisEvaluation]]:
    idx = EvidenceIndex.build(evidence)
    failing = failing_services(idx)
    onsets = service_onsets(idx)
    earliest = min(onsets.values()) if onsets else None
    upstream_roots = set(graph.most_upstream_failure(failing))
    hyps: list[RootCauseHypothesis] = []
    evals: list[HypothesisEvaluation] = []
    for comp in sorted(idx.components()):
        for rule in RULES:
            if rule.category == C.UNKNOWN and any(
                h.component == comp and h.status != HypothesisStatus.REJECTED for h in hyps
            ):
                continue
            is_sec = rule.category in SECURITY_CATEGORIES
            req_scope = "host" if is_sec else None
            if not any(
                idx.match(c, comp, graph)
                for c in rule.clauses
                if c.tag in rule.required and (req_scope is None or c.scope == req_scope) and not c.contra
            ):
                continue
            support: dict[str, float] = {}
            contra: dict[str, float] = {}
            missing: list[str] = []
            signals: set[str] = set()
            s_score = c_score = 0.0
            for clause in rule.clauses:
                matched = idx.match(clause, comp, graph)
                if matched and clause.unless and idx.by_tag_service.get((clause.unless, comp)):
                    continue
                if matched:
                    # each satisfied clause contributes its weight once, however many items match it
                    target = contra if clause.contra else support
                    for ev in matched:
                        target[ev.evidence_id] = max(target.get(ev.evidence_id, 0.0), clause.weight)
                    if clause.contra:
                        c_score += clause.weight
                    else:
                        s_score += clause.weight
                        signals |= {ev.signal.value for ev in matched}
                elif not clause.contra and clause.weight >= 2 and clause.label:
                    missing.append(clause.label)
            notes: list[str] = []
            symptoms: list[str] = []
            precedence = upstream = None
            if not is_sec:
                symptoms = sorted(graph.dependents(comp) & failing)
                upstream = comp in upstream_roots or (comp not in failing and bool(symptoms))
                if upstream and symptoms:
                    s_score += 1.0
                    notes.append(
                        f"{comp} is upstream of failing services {', '.join(symptoms[:5])} in the dependency "
                        "graph (topological correlation, not proof)"
                    )
                failing_deps = graph.dependencies(comp) & failing
                if failing_deps and comp in failing:
                    first_dep = min((onsets[d] for d in failing_deps if d in onsets), default=None)
                    if first_dep and comp in onsets and first_dep <= onsets[comp]:
                        s_score *= 0.6
                        notes.append(
                            f"dependencies {', '.join(sorted(failing_deps)[:4])} failed no later than {comp}; "
                            f"{comp} may be a symptom"
                        )
                if earliest and comp in onsets:
                    precedence = (onsets[comp] - earliest).total_seconds() <= 30
                    if precedence:
                        s_score += 0.5
                        notes.append(
                            "earliest observed failure onset (temporal precedence is correlation only)"
                        )
            hist_refs = (historical_categories or {}).get(rule.category.value, [])
            hist_ids = [eid for eid in hist_refs if eid in evidence]
            if hist_ids:
                s_score += 0.5
                for eid in hist_ids[:3]:
                    support[eid] = 0.5
                notes.append("similar historical incidents had this root-cause category")
            score = round(s_score - c_score, 2)
            conf = _confidence(score, len(signals), c_score)
            if rule.category == C.UNKNOWN and conf in (ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM):
                conf = ConfidenceLevel.LOW
            if c_score >= s_score:
                status = HypothesisStatus.REJECTED
            elif conf in (ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM):
                status = HypothesisStatus.SUPPORTED
            elif missing:
                status = HypothesisStatus.NEEDS_EVIDENCE
            else:
                status = HypothesisStatus.WEAK
            hid = f"hyp_{rule.category.value}_{comp}".replace(".", "_")
            hyps.append(
                RootCauseHypothesis(
                    hypothesis_id=hid,
                    category=rule.category,
                    component=comp,
                    description=rule.description.format(c=comp),
                    supporting_evidence=sorted(support, key=lambda k: -support[k]),
                    contradicting_evidence=sorted(contra, key=lambda k: -contra[k]),
                    confidence=conf,
                    support_score=score,
                    status=status,
                    missing_evidence=missing[:5],
                    next_action=rule.next_action.format(c=comp),
                    kind=FindingKind.DERIVED_CORRELATION,
                    origin="rules",
                    symptoms=symptoms,
                )
            )
            evals.append(
                HypothesisEvaluation(
                    hypothesis_id=hid,
                    valid_supporting=list(support),
                    valid_contradicting=list(contra),
                    causal_precedence=precedence,
                    upstream_of_symptoms=upstream,
                    notes=notes,
                )
            )
    order = sorted(
        range(len(hyps)),
        key=lambda i: (
            hyps[i].status != HypothesisStatus.REJECTED,
            hyps[i].confidence != ConfidenceLevel.INSUFFICIENT,
            hyps[i].category != C.UNKNOWN,
            hyps[i].support_score,
        ),
        reverse=True,
    )
    hyps = [hyps[i] for i in order][:max_hypotheses]
    keep = {h.hypothesis_id for h in hyps}
    evals = [e for e in evals if e.hypothesis_id in keep]
    return hyps, evals


def validate_references(
    hyp: RootCauseHypothesis, evidence: dict[str, TelemetryEvidence]
) -> HypothesisEvaluation:
    """Drop any evidence id that does not exist in the investigation (guards against fabricated LLM refs)."""
    sup = [e for e in hyp.supporting_evidence if e in evidence]
    con = [e for e in hyp.contradicting_evidence if e in evidence]
    dropped = [e for e in hyp.supporting_evidence + hyp.contradicting_evidence if e not in evidence]
    return HypothesisEvaluation(
        hypothesis_id=hyp.hypothesis_id,
        valid_supporting=sup,
        valid_contradicting=con,
        dropped_references=dropped,
    )
