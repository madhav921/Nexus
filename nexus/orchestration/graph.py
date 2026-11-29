"""LangGraph investigation workflow.

intake → triage → dispatch ─┬─ logs ─────┐
                            ├─ metrics ──┤
                            ├─ traces ───┼→ aggregate → root_cause ─┬→ (insufficient & budget left) widen → dispatch
                            ├─ network ──┤                          └→ report → remediation ─┬→ approval ⏸ → execute_verify → close
                            └─ changes ──┘                                                   └→ close
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import RetryPolicy, Send, interrupt

from nexus.agents.analysis import (
    aggregate,
    execute_and_verify,
    needs_more,
    remediation,
    report,
    root_cause,
    widen_scope,
)
from nexus.agents.specialists import SPECIALISTS, run_specialist
from nexus.agents.triage import triage_agent
from nexus.domain.investigation import IncidentContext, IncidentReport, RemediationPlan, VerificationResult
from nexus.observability.tracing import set_attrs, tracer
from nexus.orchestration.state import InvestigationRuntime, InvestigationState

Node = Any  # LangGraph node protocol (state, runtime) -> partial state update
RETRY = RetryPolicy(max_attempts=2, initial_interval=0.5)


def _wrap(fn: Callable[[InvestigationState, InvestigationRuntime], Awaitable[dict[str, Any]]]) -> Node:
    async def node(state: InvestigationState, runtime: Runtime[InvestigationRuntime]) -> dict[str, Any]:
        with tracer.start_as_current_span(f"agent {fn.__name__}") as span:
            set_attrs(
                span,
                {
                    "nexus.node": fn.__name__,
                    "nexus.iteration": state.get("iteration", 0),
                    "nexus.investigation": runtime.context.tool_ctx.investigation_id,
                },
            )
            return await fn(state, runtime.context)

    node.__name__ = fn.__name__
    return node


async def intake(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    ctx = IncidentContext.model_validate(state["incident"])
    await rt.progress("intake", f"investigating '{ctx.title}'", {})
    return {"status": "investigating", "iteration": 0}


async def dispatch(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    return {}


def route_specialists(state: InvestigationState) -> list[Send]:
    agents = [a for a in state["plan"]["agents"] if a in SPECIALISTS]
    return [Send(f"{a}_agent", state) for a in agents]


def _specialist(name: str) -> Node:
    async def node(state: InvestigationState, runtime: Runtime[InvestigationRuntime]) -> dict[str, Any]:
        with tracer.start_as_current_span(f"agent {name}") as span:
            set_attrs(span, {"nexus.node": name, "nexus.iteration": state.get("iteration", 0)})
            return await run_specialist(name, state, runtime.context)

    node.__name__ = f"{name}_agent"
    return node


def route_after_rca(state: InvestigationState, runtime: Runtime[InvestigationRuntime]) -> str:
    return "widen" if needs_more(state, runtime.context) else "report"


def route_after_remediation(state: InvestigationState) -> str:
    plan = state.get("remediation") or {}
    return "approval" if plan.get("actions") else "close"


async def approval(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    plan = RemediationPlan.model_validate(state["remediation"])
    ids = {a.action_id for a in plan.actions}
    if rt.auto_approve:
        return {"decisions": {a.action_id: "approved" for a in plan.actions[:1]}}
    await rt.progress("approval", "waiting for human approval", {"actions": sorted(ids)})
    answer = interrupt(
        {"type": "remediation_approval", "actions": [a.model_dump(mode="json") for a in plan.actions]}
    )
    raw = answer.get("decisions", {}) if isinstance(answer, dict) else {}
    decisions = {k: v for k, v in raw.items() if k in ids and v in ("approved", "rejected")}
    return {"decisions": decisions, "status": "remediating"}


async def close(state: InvestigationState, rt: InvestigationRuntime) -> dict[str, Any]:
    rep = IncidentReport.model_validate(state["report"])
    if state.get("remediation"):
        rep.remediation = RemediationPlan.model_validate(state["remediation"])
    if state.get("verification"):
        rep.verification = VerificationResult.model_validate(state["verification"])
    if state.get("hypotheses"):
        from nexus.domain.investigation import RootCauseHypothesis

        rep.hypotheses = [RootCauseHypothesis.model_validate(h) for h in state["hypotheses"]]
        if rep.top_hypothesis:
            rep.top_hypothesis = next(
                (h for h in rep.hypotheses if h.hypothesis_id == rep.top_hypothesis.hypothesis_id),
                rep.top_hypothesis,
            )
    status = state.get("status") or "reported"
    if status in ("investigating", "awaiting_approval"):
        status = "reported"
    await rt.progress("close", f"investigation finished: {status}", {})
    return {"report": rep.model_dump(mode="json"), "status": status}


def build_graph() -> StateGraph[
    InvestigationState, InvestigationRuntime, InvestigationState, InvestigationState
]:
    g = StateGraph(InvestigationState, context_schema=InvestigationRuntime)
    g.add_node("intake", _wrap(intake))
    g.add_node("triage", _wrap(triage_agent), retry_policy=RETRY)
    g.add_node("dispatch", _wrap(dispatch))
    for name in SPECIALISTS:
        g.add_node(f"{name}_agent", _specialist(name))
    g.add_node("aggregate", _wrap(aggregate))
    g.add_node("root_cause", _wrap(root_cause), retry_policy=RETRY)
    g.add_node("widen", _wrap(widen_scope))
    g.add_node("report", _wrap(report))
    g.add_node("remediation", _wrap(remediation), retry_policy=RETRY)
    g.add_node("approval", _wrap(approval))
    g.add_node("execute_verify", _wrap(execute_and_verify))
    g.add_node("close", _wrap(close))

    g.add_edge(START, "intake")
    g.add_edge("intake", "triage")
    g.add_edge("triage", "dispatch")
    g.add_conditional_edges("dispatch", route_specialists, [f"{n}_agent" for n in SPECIALISTS])
    for name in SPECIALISTS:
        g.add_edge(f"{name}_agent", "aggregate")
    g.add_edge("aggregate", "root_cause")
    g.add_conditional_edges("root_cause", route_after_rca, {"widen": "widen", "report": "report"})
    g.add_edge("widen", "dispatch")
    g.add_edge("report", "remediation")
    g.add_conditional_edges(
        "remediation", route_after_remediation, {"approval": "approval", "close": "close"}
    )
    g.add_edge("approval", "execute_verify")
    g.add_edge("execute_verify", "close")
    g.add_edge("close", END)
    return g
