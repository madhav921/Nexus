"""Specialist investigation agents: logs, metrics, traces, network and change intelligence.

Each agent calls typed diagnostic tools and turns their outputs into ``TelemetryEvidence`` that references the
underlying records (event ids, trace ids, metric selectors, change ids). Agents never write free-form conclusions.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from nexus.application.errors import public_error
from nexus.domain.investigation import (
    EvidenceSignal,
    FindingKind,
    InvestigationPlan,
    TelemetryEvidence,
)
from nexus.domain.telemetry import Severity
from nexus.intelligence.call_analysis import EXTERNAL, LATENCY_KINDS, STALL_MS, CallFinding
from nexus.orchestration.state import InvestigationRuntime, InvestigationState, ev_dump
from nexus.tools.diagnostics import (
    DeploymentHistoryOut,
    LogPatternsOut,
    MetricAnomaliesOut,
    NetworkQueryOut,
    TraceAnalysisOut,
)
from nexus.tools.registry import ToolError

log = logging.getLogger(__name__)


def _plan(state: InvestigationState) -> InvestigationPlan:
    return InvestigationPlan.model_validate(state["plan"])


def _win(p: InvestigationPlan) -> dict[str, datetime]:
    return {
        "start": p.window_start,
        "end": p.window_end,
        "baseline_start": p.baseline_start,
        "baseline_end": p.baseline_end,
    }


async def logs_agent(state: InvestigationState, rt: InvestigationRuntime) -> list[TelemetryEvidence]:
    p = _plan(state)
    out = await rt.tool(
        "get_log_patterns", {**_win(p), "min_severity": int(Severity.WARNING), "top": 40}, "logs"
    )
    assert isinstance(out, LogPatternsOut)
    evidence = []
    for pat in out.patterns:
        if pat.incident_count < 3 or not (pat.novel or pat.rate_ratio >= 3):
            continue
        for svc, count in pat.services.items():
            if count < 2:
                continue
            tags = [f"log:sig:{t}" for t in pat.tags]
            if pat.novel:
                tags.append("log:novel")
            if pat.max_severity >= Severity.ERROR:
                tags.append("log:error_spike")
            data: dict[str, Any] = {
                "template": pat.template,
                "count": count,
                "baseline_count": pat.baseline_count,
                "rate_ratio": pat.rate_ratio,
                "novel": pat.novel,
            }
            if pat.dependency and pat.dependency != svc:
                data["dependency"] = pat.dependency
            evidence.append(
                TelemetryEvidence(
                    key=f"{pat.template_id}|{svc}",
                    signal=EvidenceSignal.LOG,
                    agent="logs",
                    service=svc,
                    timestamp=pat.first_seen,
                    tags=tags,
                    summary=(
                        f"{count}× '{pat.template[:160]}' in {svc} "
                        f"({'new pattern' if pat.novel else f'{pat.rate_ratio}× baseline rate'})"
                    ),
                    references=pat.sample_event_ids,
                    data=data,
                    score=min(pat.rate_ratio, 50) / 10,
                )
            )
    return evidence[: rt.settings.max_evidence_items_per_agent * 2]


async def metrics_agent(state: InvestigationState, rt: InvestigationRuntime) -> list[TelemetryEvidence]:
    p = _plan(state)
    scope = state.get("scope_services") or p.affected_services
    topo = state.get("topology") or {}
    expanded = set(scope)
    for s in scope:
        expanded |= set(topo.get(s, []))
    out = await rt.tool(
        "get_metric_anomalies", {**_win(p), "services": sorted(expanded)[:50] or None}, "metrics"
    )
    assert isinstance(out, MetricAnomaliesOut)
    evidence = []
    for c in out.checks:
        selector = (
            f"metric:{c.name}{{service={c.service}}}[{p.window_start.isoformat()},{p.window_end.isoformat()}]"
        )
        if c.anomalous:
            tags = [f"metric:{c.name}:anomalous"]
            if c.threshold_breach:
                tags.append(f"metric:{c.name}:threshold")
            if (c.trend_r2 or 0) >= 0.85 and (c.trend_slope_per_min or 0) > 0 and c.direction == "up":
                tags.append(f"metric:{c.name}:trend_up")
            evidence.append(
                TelemetryEvidence(
                    key=f"{c.name}|{c.service}",
                    signal=EvidenceSignal.METRIC,
                    agent="metrics",
                    service=c.service,
                    timestamp=c.onset,
                    tags=tags,
                    summary=(
                        f"{c.name} on {c.service}: baseline {c.baseline_mean} → incident mean {c.incident_mean} "
                        f"(max {c.incident_max}, robust z={c.robust_z}"
                        + (
                            f", trend {c.trend_slope_per_min}/min R²={c.trend_r2}"
                            if "trend_up" in tags[-1]
                            else ""
                        )
                        + (", threshold breached" if c.threshold_breach else "")
                        + ")"
                    ),
                    references=[selector],
                    data=c.model_dump(mode="json"),
                    score=c.score,
                )
            )
        else:
            evidence.append(
                TelemetryEvidence(
                    key=f"{c.name}|{c.service}",
                    signal=EvidenceSignal.METRIC,
                    agent="metrics",
                    service=c.service,
                    tags=[f"metric:{c.name}:normal"],
                    summary=f"{c.name} on {c.service} within baseline (mean {c.incident_mean} vs {c.baseline_mean})",
                    references=[selector],
                    data=c.model_dump(mode="json"),
                )
            )
    return evidence


async def traces_agent(state: InvestigationState, rt: InvestigationRuntime) -> list[TelemetryEvidence]:
    p = _plan(state)
    out = await rt.tool("analyze_traces", {**_win(p), "max_traces": 150}, "traces")
    assert isinstance(out, TraceAnalysisOut)
    evidence = []
    total = max(out.failed_traces, 1)
    for svc, n in sorted(out.origin_failures.items(), key=lambda kv: -kv[1]):
        if n < 3 or n / total < 0.1:
            continue
        msgs = out.origin_messages.get(svc, {})
        paths = [path for path, _ in out.propagation_paths if path and path[-1] == svc][:3]
        evidence.append(
            TelemetryEvidence(
                key=f"origin|{svc}",
                signal=EvidenceSignal.TRACE,
                agent="traces",
                service=svc,
                tags=["trace:origin"],
                summary=(
                    f"{n}/{out.failed_traces} failed traces originate in {svc}"
                    + (f" ('{next(iter(msgs))[:100]}')" if msgs else "")
                    + (f"; propagation {' → '.join(reversed(paths[0]))}" if paths else "")
                ),
                references=[f"trace:{t}" for t in out.sample_traces.get(svc, [])],
                data={"failed_traces": n, "messages": msgs, "paths": paths},
                score=round(n / total * 5, 2),
                kind=FindingKind.DERIVED_CORRELATION,
            )
        )
    for svc, d in out.slow_services.items():
        evidence.append(
            TelemetryEvidence(
                key=f"slow|{svc}",
                signal=EvidenceSignal.TRACE,
                agent="traces",
                service=svc,
                tags=["trace:slow"],
                summary=f"{svc} span p95 {d['p95_ms']}ms vs baseline {d['baseline_p95_ms']}ms ({d['ratio']}×)",
                references=[f"spans:service={svc}[{p.window_start.isoformat()},{p.window_end.isoformat()}]"],
                data=d,
                score=min(d["ratio"], 50) / 10,
            )
        )
    # Only the slowest services with no slow dependency are kept as 'trace:slow' origins
    topo = state.get("topology") or {}
    slow = {e.service for e in evidence if "trace:slow" in e.tags}
    for e in evidence:
        if "trace:slow" in e.tags and set(topo.get(e.service or "", [])) & slow:
            e.tags = ["trace:slow_propagated"]
    # Call-path analysis separates a service's own time from time lost on its calls. Where the calls explain the
    # slowdown, long spans are a consequence and must not count as evidence of a slow service.
    own = {f.service: f.impact for f in out.call_findings if f.kind == "self_slow"}
    lost: dict[str, float] = {}
    for f in out.call_findings:
        if f.kind == "link_slow" or (f.kind == "unanswered" and float(f.detail["p50_ms"] or 0) >= STALL_MS):
            lost[f.service] = max(lost.get(f.service, 0.0), f.impact)
    if own or lost:
        for e in evidence:
            svc = e.service or ""
            if "trace:slow" in e.tags and (svc not in own or lost.get(svc, 0.0) > own[svc]):
                e.tags = ["trace:slow_propagated"]
    return evidence + _call_evidence(out.call_findings)


def _call_evidence(findings: list[CallFinding]) -> list[TelemetryEvidence]:
    """Evidence from call-path analysis. The largest latency and the largest error finding are tagged dominant."""
    evidence = []
    seen_latency = seen_error = False
    for f in findings:
        latency = f.kind in LATENCY_KINDS
        tag = f"trace:{f.kind}"
        d = f.detail
        if f.kind == "unanswered" and float(d.get("p50_ms") or 0) >= STALL_MS:
            tag = "trace:unanswered_stall"  # waited for a timeout, as opposed to an immediate refusal
            latency = True
        tags = [tag]
        if not (seen_latency if latency else seen_error):
            tags.append(f"{tag}:dominant")
        seen_latency, seen_error = seen_latency or latency, seen_error or not latency
        if f.kind == "link_slow":
            what = (
                f"time lost between {f.service} and {f.dependency}: median {d['baseline_p50_ms']} -> {d['p50_ms']} ms,"
                f" p95 {d['p95_ms']} ms"
            )
        elif f.kind == "self_slow":
            what = (
                f"'{f.operation[:80]}' in {f.service} itself is slower (children excluded): median "
                f"{d['baseline_p50_ms']} -> {d['p50_ms']} ms, p95 {d['p95_ms']} ms"
            )
        elif f.kind == "caller_only_error":
            what = f"{f.service} records errors calling {f.dependency}, which answered normally"
        elif f.kind == "unanswered":
            what = (
                f"calls from {f.service} to {f.dependency or 'an unknown service'} fail without reaching it"
            )
        else:
            what = f"'{f.operation[:80]}' in {f.service} fails although the calls it made succeeded"
        data: dict[str, Any] = {
            "finding": f.kind,
            "operation": f.operation,
            "calls": f.calls,
            "affected": f.affected,
            "share": f.share,
            "impact": f.impact,
            **d,
        }
        if f.dependency == EXTERNAL:
            data["external_dependency"] = True
        elif f.dependency:
            data["dependency"] = f.dependency
        evidence.append(
            TelemetryEvidence(
                key=f"call|{f.kind}|{f.service}|{f.dependency}",
                signal=EvidenceSignal.TRACE,
                agent="traces",
                service=f.service,
                tags=tags,
                summary=f"{what} ({f.affected}/{f.calls} calls)",
                references=[f"trace:{t}" for t in f.sample_traces],
                data=data,
                score=round(min(f.impact, 10.0), 3),
                kind=FindingKind.DERIVED_CORRELATION,
            )
        )
    return evidence


async def network_agent(state: InvestigationState, rt: InvestigationRuntime) -> list[TelemetryEvidence]:
    p = _plan(state)
    merged: dict[tuple[str, str | None], TelemetryEvidence] = {}
    for tool in ("query_zeek_events", "query_suricata_alerts"):
        try:
            out = await rt.tool(
                tool, {"start": p.window_start, "end": p.window_end, "limit": 20000}, "network"
            )
        except ToolError:
            continue
        assert isinstance(out, NetworkQueryOut)
        for f in out.findings:
            key = (f.kind, f.src)
            tags = [f"net:{f.kind}"] + (["net:confirmed"] if f.confirmed else [])
            if f.kind == "ids_alert" and "SCAN" in str(f.data.get("signature", "")).upper():
                tags.append("net:ids_scan_signature")
            if f.kind == "brute_force_auth" and f.data.get("successes_after"):
                tags.append("net:auth_success_after_failures")
            if key in merged:
                merged[key].references = sorted(set(merged[key].references) | set(f.event_ids))[:40]
                merged[key].data.setdefault("sensors", []).append(tool)
                continue
            merged[key] = TelemetryEvidence(
                key=f"{f.kind}|{f.src}",
                signal=EvidenceSignal.NETWORK,
                agent="network",
                host=f.src,
                timestamp=f.first_seen,
                tags=tags,
                kind=FindingKind.OBSERVED_FACT if f.confirmed else FindingKind.DERIVED_CORRELATION,
                summary=("CONFIRMED IDS alert: " if f.confirmed else "Heuristic indicator: ") + f.summary,
                references=f.event_ids,
                data={**f.data, "dst": f.dst, "sensors": [tool]},
                score=f.score,
            )
    return list(merged.values())


async def changes_agent(state: InvestigationState, rt: InvestigationRuntime) -> list[TelemetryEvidence]:
    p = _plan(state)
    out = await rt.tool("get_deployment_history", {"start": p.baseline_start, "end": p.window_end}, "changes")
    assert isinstance(out, DeploymentHistoryOut)
    return [
        TelemetryEvidence(
            key=c.change_id,
            signal=EvidenceSignal.CHANGE,
            agent="changes",
            service=c.service,
            timestamp=c.timestamp,
            tags=[f"change:{c.kind.value}"],
            summary=(
                f"{c.kind.value} at {c.timestamp.isoformat()} on {c.service or 'unknown service'}: {c.description}"
                + (f" ({c.previous_version} → {c.version})" if c.version else "")
            ),
            references=[f"change:{c.change_id}"],
            data=c.model_dump(mode="json"),
            kind=FindingKind.OBSERVED_FACT,
        )
        for c in out.changes
    ]


SPECIALISTS = {
    "logs": logs_agent,
    "metrics": metrics_agent,
    "traces": traces_agent,
    "network": network_agent,
    "changes": changes_agent,
}


async def run_specialist(name: str, state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    """Run one specialist with error isolation: a failing agent is reported, not fatal to the investigation."""
    it = state.get("iteration", 0)
    calls_before = rt.tool_ctx.budget.calls
    try:
        items = await SPECIALISTS[name](state, rt)
        await rt.progress(name, f"{len(items)} evidence items", {"iteration": it})
        return {
            "evidence": ev_dump(items),
            "agent_reports": [
                {
                    "agent": name,
                    "iteration": it,
                    "status": "ok",
                    "evidence_count": len(items),
                    "tool_calls": rt.tool_ctx.budget.calls - calls_before,
                }
            ],
        }
    except Exception as exc:
        log.warning("specialist %s failed", name, exc_info=True)
        msg = public_error(exc)
        await rt.progress(name, f"failed: {msg}", {"iteration": it})
        return {
            "errors": [f"{name}: {msg}"[:500]],
            "agent_reports": [{"agent": name, "iteration": it, "status": "failed", "error": msg[:300]}],
        }
