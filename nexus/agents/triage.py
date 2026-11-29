"""Incident Triage Agent: scopes the investigation, classifies the incident and plans which specialists run."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from nexus.domain.investigation import (
    Domain,
    IncidentCategory,
    IncidentContext,
    IncidentSeverity,
    InvestigationPlan,
)
from nexus.orchestration.state import InvestigationRuntime, InvestigationState
from nexus.providers.interfaces import ChatMessage
from nexus.security.prompt_safety import SYSTEM_GUARD, wrap_untrusted
from nexus.tools.diagnostics import LogPatternsOut, MetricAnomaliesOut, NetworkQueryOut, TopologyOut
from nexus.tools.registry import ToolError

ENTRY_SERVICES = {"frontend", "frontend-proxy", "api-gateway", "gateway", "web"}


class LlmTriage(BaseModel):
    category: IncidentCategory
    rationale: str = Field(max_length=1000)


def windows(ctx: IncidentContext) -> tuple[datetime, datetime, datetime, datetime]:
    dur = ctx.window_end - ctx.window_start
    baseline = max(timedelta(minutes=20), min(dur * 2, timedelta(hours=6)))
    return ctx.window_start, ctx.window_end, ctx.window_start - baseline, ctx.window_start


def _severity(anoms: MetricAnomaliesOut, net: list[NetworkQueryOut]) -> tuple[IncidentSeverity, list[str]]:
    why = []
    err = {c.service: c.incident_max or 0 for c in anoms.checks if c.anomalous and c.name == "error_rate"}
    down = {c.service for c in anoms.checks if c.anomalous and c.name == "availability"}
    entry_err = max((v for s, v in err.items() if s in ENTRY_SERVICES), default=0.0)
    findings = [f for n in net for f in n.findings]
    if (
        entry_err > 0.2
        or (down and entry_err > 0.05)
        or any(f.kind == "brute_force_auth" and f.data.get("successes_after") for f in findings)
    ):
        why.append("user-facing error rate > 20% or confirmed account compromise indicator")
        return IncidentSeverity.SEV1, why
    if entry_err > 0.05 or down or any(f.confirmed for f in findings) or len(err) >= 3:
        why.append("user-facing errors, a service down, confirmed IDS alerts, or ≥3 services erroring")
        return IncidentSeverity.SEV2, why
    if err or findings:
        why.append("limited-impact anomalies")
        return IncidentSeverity.SEV3, why
    return IncidentSeverity.SEV4, ["no anomalies found in the triage scan"]


async def triage_agent(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    ctx = IncidentContext.model_validate(state["incident"])
    start, end, b_start, b_end = windows(ctx)
    rationale: list[str] = []
    topo = await rt.tool("get_service_topology", {"start": b_start, "end": end}, "triage")
    assert isinstance(topo, TopologyOut)
    known = sorted({s for e in topo.edges for s in e} | set(ctx.services_hint))
    rt.tool_ctx.deps.known_services = set(known)
    anoms = await rt.tool(
        "get_metric_anomalies",
        {
            "start": start,
            "end": end,
            "baseline_start": b_start,
            "baseline_end": b_end,
            "services": known[:50] or None,
            "metrics": ["error_rate", "availability", "latency_p99_ms"],
        },
        "triage",
    )
    assert isinstance(anoms, MetricAnomaliesOut)
    net: list[NetworkQueryOut] = []
    for tool in ("query_zeek_events", "query_suricata_alerts"):
        try:
            r = await rt.tool(tool, {"start": start, "end": end, "limit": 5000}, "triage")
            assert isinstance(r, NetworkQueryOut)
            net.append(r)
        except ToolError as exc:
            rationale.append(f"{tool} unavailable: {exc}")
    affected = sorted({c.service for c in anoms.checks if c.anomalous and c.service})
    findings = [f for n in net for f in n.findings]
    log_spike = False
    if not anoms.checks:
        # No metrics exported for this system: fall back to log error-rate change to size the incident.
        rationale.append("no metrics available for the window; severity estimated from logs")
        pats = await rt.tool(
            "get_log_patterns",
            {
                "start": start,
                "end": end,
                "baseline_start": b_start,
                "baseline_end": b_end,
                "min_severity": 40,
                "top": 10,
            },
            "triage",
        )
        assert isinstance(pats, LogPatternsOut)
        spiking = [p for p in pats.patterns if p.incident_count >= 5 and (p.novel or p.rate_ratio >= 3)]
        log_spike = bool(spiking)
        affected = sorted({s for p in spiking for s in p.services})
    security = bool(findings) and (ctx.domain_hint != Domain.RELIABILITY)
    domain = ctx.domain_hint or (Domain.SECURITY if security and len(affected) <= 2 else Domain.RELIABILITY)
    category = IncidentCategory.UNKNOWN
    if domain == Domain.SECURITY and findings:
        top = max(findings, key=lambda f: (f.confirmed, f.score))
        category = IncidentCategory(top.kind) if top.kind in IncidentCategory._value2member_map_ else category
        rationale.append(f"network findings: {', '.join(sorted({f.kind for f in findings}))}")
    if affected:
        rationale.append(f"metric anomalies in {', '.join(affected[:8])}")
    severity, why = _severity(anoms, net)
    if log_spike and severity == IncidentSeverity.SEV4:
        severity, why = IncidentSeverity.SEV3, ["error-log spike without metrics to size user impact"]
    rationale += why
    llm = rt.models.client("classification")
    if llm is not None and rt.models.tracker.total_tokens < rt.settings.llm_token_budget:
        try:
            msgs = [
                ChatMessage(role="system", content=SYSTEM_GUARD + " Classify the incident category."),
                ChatMessage(
                    role="user",
                    content=f"Title: {rt.redactor.text(ctx.title)}\n"
                    + wrap_untrusted(
                        "triage-signals",
                        rt.redactor.obj(
                            {
                                "description": ctx.description[:2000],
                                "anomalies": [c.model_dump(mode="json") for c in anoms.checks if c.anomalous][
                                    :30
                                ],
                                "network": [f.summary for f in findings][:10],
                            }
                        ),
                    ),
                ),
            ]
            out = await llm.structured(msgs, LlmTriage)
            rationale.append(f"LLM classification (unverified): {out.category.value} — {out.rationale[:300]}")
            if category == IncidentCategory.UNKNOWN:
                category = out.category
        except Exception as exc:  # LLM failure must never block a deterministic investigation
            rationale.append(f"LLM classification skipped: {type(exc).__name__}")
    agents = ["logs", "metrics", "traces", "changes"]
    if findings or domain == Domain.SECURITY:
        agents.append("network")
    if domain == Domain.SECURITY:
        agents = ["network", "logs", "changes", "metrics"]
    plan = InvestigationPlan(
        category_guess=category,
        domain=domain,
        severity=severity,
        affected_services=affected,
        affected_hosts=sorted({f.src for f in findings if f.src})[:20],
        window_start=start,
        window_end=end,
        baseline_start=b_start,
        baseline_end=b_end,
        agents=agents,
        rationale=rationale,
    )
    await rt.progress(
        "triage",
        f"{domain.value} incident, {severity.value}; agents: {', '.join(agents)}",
        {"affected": affected},
    )
    return {
        "plan": plan.model_dump(mode="json"),
        "known_services": known,
        "topology": {c: sorted(d for (a, d) in topo.edges if a == c) for c in {a for a, _ in topo.edges}},
        "scope_services": affected or known,
        "iteration": state.get("iteration", 0),
        "agent_reports": [{"agent": "triage", "iteration": 0, "status": "ok", "notes": rationale}],
    }
