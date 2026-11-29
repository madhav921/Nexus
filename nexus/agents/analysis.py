"""Evidence aggregation, Root Cause Analysis, reporting, Remediation and Verification agents."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from nexus.domain.investigation import (
    ApprovalStatus,
    ConfidenceLevel,
    EvidenceSignal,
    FindingKind,
    HypothesisStatus,
    IncidentCategory,
    IncidentContext,
    IncidentReport,
    InvestigationPlan,
    RemediationPlan,
    RootCauseHypothesis,
    SimilarIncident,
    TelemetryEvidence,
    TimelineEntry,
    VerificationOutcome,
    VerificationResult,
)
from nexus.intelligence.causal_analysis import (
    EvidenceIndex,
    failing_services,
    generate_hypotheses,
    service_onsets,
)
from nexus.intelligence.topology import ServiceGraph
from nexus.orchestration.state import InvestigationRuntime, InvestigationState, ev_dump, ev_load
from nexus.providers.interfaces import ChatMessage
from nexus.remediation.service import execute_action
from nexus.security.prompt_safety import SYSTEM_GUARD, wrap_untrusted
from nexus.tools.diagnostics import HistoricalSearchOut, RunbookSearchOut
from nexus.tools.registry import ToolError

CHANGE_NEAR = timedelta(minutes=10)
CHANGE_FAR = timedelta(minutes=30)


def _graph(state: InvestigationState) -> ServiceGraph:
    return ServiceGraph((a, b) for a, bs in (state.get("topology") or {}).items() for b in bs)


async def aggregate(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    """Derive cross-signal correlations: incident onset, change timing relative to onset."""
    evidence = ev_load(state)
    idx = EvidenceIndex.build(evidence)
    onsets = service_onsets(idx)
    onset = min(onsets.values()) if onsets else None
    failing = failing_services(idx)
    updated = []
    for ev in evidence.values():
        if ev.signal != EvidenceSignal.CHANGE or onset is None or not ev.timestamp:
            continue
        kind = ev.tags[0].split(":")[1]
        base = [t for t in ev.tags if not t.startswith(f"change:{kind}:")]
        ref_onset = onsets.get(ev.service or "", onset)
        delta = ref_onset - ev.timestamp
        rel = None
        if timedelta(0) <= delta <= CHANGE_NEAR:
            rel = "precedes"
        elif CHANGE_NEAR < delta <= CHANGE_FAR:
            rel = "precedes_far"
        elif delta < timedelta(0):
            rel = "after_onset"
        tags = base + ([f"change:{kind}:{rel}"] if rel else [])
        if tags != ev.tags:
            ev.tags = tags
            ev.data["minutes_before_onset"] = round(delta.total_seconds() / 60, 1)
            ev.data["service_failing"] = ev.service in failing
            ev.kind = FindingKind.DERIVED_CORRELATION
            updated.append(ev)
    await rt.progress(
        "aggregate",
        f"{len(evidence)} evidence items; onset {onset.isoformat() if onset else 'unknown'}",
        {"failing": sorted(failing)},
    )
    return {"evidence": ev_dump(updated), "onset": onset.isoformat() if onset else None}


class LlmHypothesis(BaseModel):
    category: IncidentCategory
    component: str = Field(max_length=200)
    description: str = Field(max_length=600)
    supporting_evidence: list[str] = Field(default_factory=list, max_length=20)
    contradicting_evidence: list[str] = Field(default_factory=list, max_length=20)


class LlmReview(BaseModel):
    critique: str = Field(default="", max_length=2000)
    additional_hypotheses: list[LlmHypothesis] = Field(default_factory=list, max_length=3)
    injection_suspected: bool = False


async def root_cause(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    evidence = ev_load(state)
    plan = InvestigationPlan.model_validate(state["plan"])
    graph = _graph(state)
    # Historical similarity as additional (weak) evidence
    log_ev = sorted((e for e in evidence.values() if e.signal == EvidenceSignal.LOG), key=lambda e: -e.score)[
        :5
    ]
    query = " ".join(
        [
            *(str(e.data.get("template", "")) for e in log_ev),
            *(e.summary for e in evidence.values() if e.signal == EvidenceSignal.NETWORK),
        ][:8]
    )
    similar: list[SimilarIncident] = []
    new_ev: list[TelemetryEvidence] = []
    notes: list[str] = []
    if query.strip():
        try:
            out = await rt.tool(
                "search_historical_incidents",
                {"query": query[:1900], "services": plan.affected_services[:10], "k": 5},
                "root_cause",
            )
            assert isinstance(out, HistoricalSearchOut)
            similar = out.incidents
        except ToolError as exc:
            notes.append(f"historical incident search unavailable: {exc}")
    hist: dict[str, list[str]] = {}
    for inc in similar[:3]:
        if not inc.root_cause_category:
            continue
        ev = TelemetryEvidence(
            signal=EvidenceSignal.HISTORICAL,
            agent="root_cause",
            tags=[f"hist:{inc.root_cause_category}"],
            summary=f"Similar past incident {inc.incident_ref}: {inc.title} (root cause: {inc.root_cause_category})",
            references=[f"historical_incident:{inc.incident_ref}"],
            data=inc.model_dump(mode="json"),
            score=inc.score,
            kind=FindingKind.DERIVED_CORRELATION,
        )
        new_ev.append(ev)
        evidence[ev.evidence_id] = ev
        hist.setdefault(inc.root_cause_category, []).append(ev.evidence_id)
    hyps, evals = generate_hypotheses(evidence, graph, hist)
    llm = rt.models.client("investigation")
    if llm is not None and hyps and rt.models.tracker.total_tokens < rt.settings.llm_token_budget:
        try:
            review = await _llm_review(llm, rt, evidence, hyps)
            notes.append(f"LLM critique (AI-generated, unverified): {review.critique[:1500]}")
            if review.injection_suspected:
                notes.append(
                    "LLM flagged possible prompt-injection content inside telemetry; it was not followed."
                )
            for h in review.additional_hypotheses:
                sup = [e for e in h.supporting_evidence if e in evidence]
                con = [e for e in h.contradicting_evidence if e in evidence]
                dropped = len(h.supporting_evidence) + len(h.contradicting_evidence) - len(sup) - len(con)
                if dropped:
                    notes.append(
                        f"Dropped {dropped} fabricated/unknown evidence references from an LLM hypothesis."
                    )
                if not sup:
                    continue
                hid = f"hyp_llm_{h.category.value}_{h.component}".replace(".", "_")
                if any(x.hypothesis_id == hid for x in hyps):
                    continue
                hyps.append(
                    RootCauseHypothesis(
                        hypothesis_id=hid,
                        category=h.category,
                        component=h.component,
                        description=h.description,
                        supporting_evidence=sup,
                        contradicting_evidence=con,
                        support_score=round(len(sup) * 0.75 - len(con), 2),
                        confidence=ConfidenceLevel.LOW,
                        status=HypothesisStatus.NEEDS_EVIDENCE,
                        kind=FindingKind.AI_HYPOTHESIS,
                        origin="llm",
                        missing_evidence=["independent deterministic corroboration"],
                    )
                )
        except Exception as exc:
            notes.append(f"LLM review skipped: {type(exc).__name__}: {str(exc)[:200]}")
    await rt.progress(
        "root_cause",
        f"{len(hyps)} hypotheses; top: "
        + (f"{hyps[0].category.value} @ {hyps[0].component}" if hyps else "none"),
        {},
    )
    return {
        "hypotheses": [h.model_dump(mode="json") for h in hyps],
        "evaluations": [e.model_dump(mode="json") for e in evals],
        "similar_incidents": [s.model_dump(mode="json") for s in similar],
        "evidence": ev_dump(new_ev),
        "llm_notes": notes,
    }


async def _llm_review(
    llm: Any,
    rt: InvestigationRuntime,
    evidence: dict[str, TelemetryEvidence],
    hyps: list[RootCauseHypothesis],
) -> LlmReview:
    ev_list = [
        {
            "id": e.evidence_id,
            "signal": e.signal.value,
            "service": e.service,
            "host": e.host,
            "summary": e.summary,
        }
        for e in sorted(evidence.values(), key=lambda e: -e.score)[:60]
        if not any(t.endswith(":normal") for t in e.tags)
    ]
    hyp_list = [
        {
            "id": h.hypothesis_id,
            "category": h.category.value,
            "component": h.component,
            "score": h.support_score,
            "supporting": h.supporting_evidence[:8],
            "contradicting": h.contradicting_evidence[:5],
        }
        for h in hyps[:6]
    ]
    msgs = [
        ChatMessage(
            role="system",
            content=SYSTEM_GUARD + " You are reviewing a root-cause analysis. Critique the "
            "ranked hypotheses: which evidence is weak, what is a symptom vs a cause, what is missing. You may "
            "propose up to 3 additional hypotheses but ONLY citing evidence ids from the list. Do not claim "
            "causation from timing alone.",
        ),
        ChatMessage(
            role="user",
            content=wrap_untrusted("evidence", rt.redactor.obj(ev_list))
            + "\n\n"
            + wrap_untrusted("hypotheses", hyp_list),
        ),
    ]
    review: LlmReview = await llm.structured(msgs, LlmReview)
    return review


def needs_more(state: InvestigationState, rt: InvestigationRuntime) -> bool:
    hyps = [RootCauseHypothesis.model_validate(h) for h in state.get("hypotheses") or []]
    good = [
        h
        for h in hyps
        if h.confidence in (ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM)
        and h.status != HypothesisStatus.REJECTED
    ]
    return (
        not good
        and state.get("iteration", 0) < rt.settings.max_investigation_iterations
        and rt.time_left() > 30
    )


async def widen_scope(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    """Conditional re-investigation: widen the window/baseline and scope to every known service."""
    plan = InvestigationPlan.model_validate(state["plan"])
    dur = plan.window_end - plan.window_start
    # The incident window is kept (moving it earlier would mix pre-incident data into it); the baseline is
    # lengthened and every known service plus the network agent are brought into scope.
    plan.baseline_start = plan.baseline_start - dur
    plan.rationale.append(
        f"iteration {state.get('iteration', 0) + 1}: no well-supported hypothesis; "
        "widened baseline and scope to all known services"
    )
    if "network" not in plan.agents:
        plan.agents.append("network")
    await rt.progress("validate", "evidence insufficient — re-investigating with a wider scope", {})
    return {
        "plan": plan.model_dump(mode="json"),
        "iteration": state.get("iteration", 0) + 1,
        "scope_services": state.get("known_services") or plan.affected_services,
    }


async def report(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    ctx = IncidentContext.model_validate(state["incident"])
    plan = InvestigationPlan.model_validate(state["plan"])
    evidence = ev_load(state)
    hyps = [RootCauseHypothesis.model_validate(h) for h in state.get("hypotheses") or []]
    viable = [h for h in hyps if h.status != HypothesisStatus.REJECTED]
    top = viable[0] if viable and viable[0].confidence != ConfidenceLevel.INSUFFICIENT else None
    timeline = sorted(
        (
            TimelineEntry(
                timestamp=e.timestamp,
                label=e.summary[:200],
                kind=e.kind,
                signal=e.signal,
                service=e.service or e.host,
                evidence_id=e.evidence_id,
            )
            for e in evidence.values()
            if e.timestamp and not any(t.endswith(":normal") for t in e.tags)
        ),
        key=lambda t: t.timestamp,
    )[:60]
    changes = [
        e.summary
        for e in evidence.values()
        if e.signal == EvidenceSignal.CHANGE
        and any(t.endswith(":precedes") or t.endswith(":precedes_far") for t in e.tags)
    ]
    affected = sorted(
        failing_services(EvidenceIndex.build(evidence))
        | ({top.component} if top and top.component else set())
    )
    unknowns = list(top.missing_evidence) if top else ["No hypothesis is supported by sufficient evidence."]
    unknowns += [f"agent failure: {e}" for e in state.get("errors") or []]
    caveats = [
        "Hypothesis ranking uses deterministic evidence weights; scores are heuristic, not calibrated probabilities.",
        "Temporal and topological correlation are not proof of causation; only verified remediation confirms a cause.",
    ]
    if rt.models.client("investigation") is not None:
        caveats.append("Sections marked AI-generated come from an LLM and were not independently verified.")
    category = top.category if top else plan.category_guess
    if top:
        summary = (
            f"Most likely initiating cause: {top.description} Evidence strength: {top.confidence.value} "
            f"({len(top.supporting_evidence)} supporting, {len(top.contradicting_evidence)} contradicting). "
        )
        if top.symptoms:
            summary += f"Downstream symptoms: {', '.join(top.symptoms)}. "
        alt = [h for h in viable[1:3] if h.support_score > 0]
        if alt:
            summary += "Alternatives: " + "; ".join(f"{h.category.value} @ {h.component}" for h in alt) + "."
    else:
        summary = (
            "No root cause could be established with sufficient evidence. See unknowns for what is missing."
        )
    rep = IncidentReport(
        incident_id=ctx.incident_id,
        title=ctx.title,
        category=category,
        domain=plan.domain,
        severity=plan.severity,
        onset=datetime.fromisoformat(str(state["onset"])) if state.get("onset") else None,
        affected_services=affected,
        symptom_services=top.symptoms if top else [],
        summary=summary,
        top_hypothesis=top,
        hypotheses=hyps,
        timeline=timeline,
        preceding_changes=changes,
        similar_incidents=[SimilarIncident.model_validate(s) for s in state.get("similar_incidents") or []],
        remediation=None,
        verification=None,
        unknowns=unknowns[:10],
        caveats=caveats,
        mode="llm-assisted" if rt.models.client("investigation") else "deterministic",
    )
    await rt.progress("report", summary[:300], {})
    return {"report": rep.model_dump(mode="json"), "status": "reported"}


async def remediation(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    rep = IncidentReport.model_validate(state["report"])
    top = rep.top_hypothesis
    if top is None or top.confidence in (ConfidenceLevel.INSUFFICIENT,):
        return {
            "remediation": RemediationPlan(
                hypothesis_id=None, notes=["No sufficiently supported hypothesis; no action recommended."]
            ).model_dump(mode="json")
        }
    refs: list[str] = []
    try:
        rb = await rt.tool(
            "search_runbooks", {"query": f"{top.category.value} {top.description}", "k": 3}, "remediation"
        )
        assert isinstance(rb, RunbookSearchOut)
        refs = [f"{c.source}#{c.chunk_id}" for c in rb.chunks]
        plan = await rt.tool(
            "generate_remediation_plan",
            {"hypothesis": top.model_dump(mode="json"), "runbook_refs": refs},
            "remediation",
        )
        assert isinstance(plan, RemediationPlan)
    except ToolError as exc:
        return {
            "remediation": RemediationPlan(
                hypothesis_id=top.hypothesis_id, notes=[f"remediation planning unavailable: {exc}"]
            ).model_dump(mode="json"),
            "errors": [f"remediation: {exc}"],
        }
    await rt.progress(
        "remediation",
        f"{len(plan.actions)} actions proposed (approval required)",
        {"actions": [a.action_id for a in plan.actions]},
    )
    return {
        "remediation": plan.model_dump(mode="json"),
        "status": "awaiting_approval" if plan.actions else "reported",
    }


async def execute_and_verify(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    plan = RemediationPlan.model_validate(state["remediation"])
    decisions = state.get("decisions") or {}
    approved = []
    for a in plan.actions:
        d = decisions.get(a.action_id)
        a.approval_status = (
            ApprovalStatus.APPROVED
            if d == "approved"
            else (ApprovalStatus.REJECTED if d == "rejected" else a.approval_status)
        )
        if a.approval_status == ApprovalStatus.APPROVED:
            approved.append(a)
    if not approved:
        return {
            "remediation": plan.model_dump(mode="json"),
            "status": "unresolved",
            "verification": VerificationResult(
                outcome=VerificationOutcome.INCONCLUSIVE, summary="No action approved; recovery not verified."
            ).model_dump(mode="json"),
        }
    at = rt.clock()
    for a in approved:
        await execute_action(a, rt.executor, at)
        await rt.progress(
            "remediation", f"{a.action_type.value} on {a.target}: {a.execution_status.value}", {}
        )
    window = await rt.post_action(approved, at) if rt.post_action else None
    if window is None or not any(a.execution_status.value == "succeeded" for a in approved):
        res = VerificationResult(
            outcome=VerificationOutcome.INCONCLUSIVE,
            summary="Action not executed successfully or no post-action telemetry window available.",
        )
    else:
        p = InvestigationPlan.model_validate(state["plan"])
        rep = IncidentReport.model_validate(state["report"])
        evidence = ev_load(state)
        top = rep.top_hypothesis
        sigs = []
        if top:
            for eid in top.supporting_evidence:
                e = evidence.get(eid)
                if e and e.signal == EvidenceSignal.LOG and e.data.get("template"):
                    sigs.append(_signature_text(str(e.data["template"])))
        services = sorted(
            set(rep.affected_services) & set(state.get("known_services") or rep.affected_services)
        )
        hosts = [top.component] if top and top.component and rep.domain.value == "security" else []
        try:
            out = await rt.tool(
                "verify_recovery",
                {
                    "before": {
                        "start": p.window_start,
                        "end": p.window_end,
                        "baseline_start": p.baseline_start,
                        "baseline_end": p.baseline_end,
                    },
                    "after": {"start": window[0], "end": window[1]},
                    "services": services[:20],
                    "failure_signatures": [s for s in dict.fromkeys(sigs) if s][:5],
                    "hosts": hosts,
                },
                "verification",
            )
            assert isinstance(out, VerificationResult)
            res = out
        except ToolError as exc:
            res = VerificationResult(
                outcome=VerificationOutcome.INCONCLUSIVE, summary=f"verification failed to run: {exc}"
            )
    status = "resolved" if res.outcome == VerificationOutcome.RECOVERED else "unresolved"
    hyps = state.get("hypotheses") or []
    if res.outcome == VerificationOutcome.RECOVERED and approved and approved[0].hypothesis_id:
        for h in hyps:
            if h["hypothesis_id"] == approved[0].hypothesis_id:
                h["status"], h["kind"] = (
                    HypothesisStatus.VERIFIED.value,
                    FindingKind.VERIFIED_CONCLUSION.value,
                )
    await rt.progress("verification", res.summary, {"outcome": res.outcome.value})
    return {
        "remediation": plan.model_dump(mode="json"),
        "verification": res.model_dump(mode="json"),
        "status": status,
        "hypotheses": hyps,
    }


def _signature_text(template: str) -> str:
    """Longest literal run of a Drain template, usable as a plain-text search signature."""
    parts = [p.strip(" :,()'\"") for p in template.replace("<*>", "\x00").split("\x00")]
    for tok in ("<NUM>", "<IP>", "<ID>", "<HEX>", "<UUID>", "<BLOCK>"):
        parts = [x for p in parts for x in p.split(tok)]
    best = max((p.strip() for p in parts), key=len, default="")
    return best[:120] if len(best) >= 12 else ""
