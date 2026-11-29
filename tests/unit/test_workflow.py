"""LangGraph workflow behaviour: HITL interrupts, checkpoint resume, bounded loops, budgets, wrong-fix detection."""

from __future__ import annotations

from typing import Any

import pytest

from nexus.application.engine import InvestigationEngine
from nexus.config import Settings
from nexus.domain.ports import TelemetryGateway
from nexus.infrastructure.telemetry.memory_store import MemoryTelemetryStore
from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
from nexus.knowledge.seed import seed_knowledge
from nexus.providers.registry import ModelRegistry
from nexus.simulation.harness import prepare, simulation_hooks
from nexus.simulation.scenarios import get_scenario
from nexus.simulation.topology import edges


async def _setup(scenario: str, **settings_kw: Any) -> tuple[InvestigationEngine, Any, Any]:
    settings = Settings(_env_file=None, environment="test", **settings_kw)
    store = MemoryTelemetryStore()
    gw = TelemetryGateway(store, store, store, store)
    models = ModelRegistry(settings)
    kb = KnowledgeBase(MemoryKnowledgeStore(), models.embedder)
    await seed_knowledge(kb, "t")
    engine = InvestigationEngine(settings, gw, kb, models, static_topology=edges())
    prepared = await prepare(get_scenario(scenario), store, "t", "inc")
    return engine, prepared, store


def _rt(engine: InvestigationEngine, prepared: Any, store: Any, **kw: Any) -> Any:
    executor, post_action, clock = simulation_hooks(prepared, store, "t")
    return engine.runtime(
        "t", "test", "admin", "inv", post_action=post_action, clock=clock, executor=executor, **kw
    )


async def test_interrupts_for_approval_then_resumes_and_verifies():
    engine, prepared, store = await _setup("deployment_regression")
    rt = _rt(engine, prepared, store)
    out = await engine.start(prepared.incident, rt, "inv")
    assert out["__interrupt__"][0].value["type"] == "remediation_approval"
    snap = await engine.snapshot("inv")
    assert snap["next"] == ["approval"] and snap["values"]["evidence"]
    actions = out["remediation"]["actions"]
    assert actions[0]["action_type"] == "rollback_deployment" and actions[0]["approval_status"] == "pending"
    out = await engine.resume("inv", rt, {"decisions": {actions[0]["action_id"]: "approved"}})
    assert out["status"] == "resolved" and out["verification"]["outcome"] == "recovered"
    assert out["report"]["top_hypothesis"]["status"] == "verified"


async def test_rejected_actions_are_not_executed():
    engine, prepared, store = await _setup("service_crash")
    rt = _rt(engine, prepared, store)
    out = await engine.start(prepared.incident, rt, "inv")
    decisions = {a["action_id"]: "rejected" for a in out["remediation"]["actions"]}
    out = await engine.resume("inv", rt, {"decisions": decisions})
    assert out["status"] == "unresolved" and out["verification"]["outcome"] == "inconclusive"
    assert all(a["execution_status"] == "not_started" for a in out["remediation"]["actions"])
    assert prepared.sim.resolved_at is None


async def test_unknown_or_forged_decisions_are_ignored():
    engine, prepared, store = await _setup("service_crash")
    rt = _rt(engine, prepared, store)
    await engine.start(prepared.incident, rt, "inv")
    out = await engine.resume("inv", rt, {"decisions": {"act_forged": "approved"}, "approve_all": True})
    assert out["status"] == "unresolved" and prepared.sim.resolved_at is None


async def test_wrong_fix_is_reported_as_not_recovered():
    """Approving an action that does not address the fault must not be reported as success."""
    engine, prepared, store = await _setup("memory_leak")
    rt = _rt(engine, prepared, store)
    out = await engine.start(prepared.incident, rt, "inv")
    from nexus.domain.investigation import RemediationAction

    # Swap in an action against the wrong target, as an operator might do by mistake
    plan = out["remediation"]
    plan["actions"][0]["target"] = "ad"
    await engine.graph.aupdate_state(engine.config("inv"), {"remediation": plan})
    out = await engine.resume("inv", rt, {"decisions": {plan["actions"][0]["action_id"]: "approved"}})
    assert (
        RemediationAction.model_validate(out["remediation"]["actions"][0]).execution_status.value
        == "succeeded"
    )
    assert out["verification"]["outcome"] in ("not_recovered", "partial")
    assert out["status"] == "unresolved"


async def test_resume_after_crash_keeps_evidence(monkeypatch):
    """Simulate a process crash in root-cause analysis; resuming from the checkpoint reuses collected evidence."""
    engine, prepared, store = await _setup("database_connection_exhaustion")
    rt = _rt(engine, prepared, store)
    import nexus.agents.analysis as analysis

    original = analysis.generate_hypotheses
    calls = {"n": 0}

    def boom(*a: Any, **k: Any) -> Any:
        calls["n"] += 1
        raise RuntimeError("worker crashed")

    monkeypatch.setattr(analysis, "generate_hypotheses", boom)
    with pytest.raises(RuntimeError):
        await engine.start(prepared.incident, rt, "inv")
    snap = await engine.snapshot("inv")
    assert snap["next"] == ["root_cause"] and len(snap["values"]["evidence"]) > 20
    tool_calls_before = rt.tool_ctx.budget.calls
    monkeypatch.setattr(analysis, "generate_hypotheses", original)
    out = await engine.resume("inv", rt, None)
    assert out["hypotheses"][0]["category"] == "db_connection_exhaustion"
    # specialists were not re-run: only root-cause/remediation tools were called after resume
    assert rt.tool_ctx.budget.calls - tool_calls_before <= 4


async def test_reinvestigation_is_bounded():
    engine, prepared, _ = await _setup("healthy", max_investigation_iterations=2)
    rt = engine.runtime("t", "test", "admin", "inv")
    out = await engine.start(prepared.incident, rt, "inv")
    assert out["iteration"] == 2  # tried twice to widen, then stopped
    assert out["report"]["top_hypothesis"] is None or out["report"]["top_hypothesis"]["confidence"] in (
        "low",
        "insufficient",
    )
    assert not out.get("__interrupt__")


async def test_tool_budget_exhaustion_degrades_gracefully():
    engine, prepared, _ = await _setup("database_connection_exhaustion", max_tool_calls=6)
    out = await engine.start(prepared.incident, engine.runtime("t", "test", "admin", "inv"), "inv")
    assert any("budget" in e for e in out.get("errors", []))
    assert out["report"]  # still produces a report stating what is unknown


async def test_security_investigation():
    engine, prepared, store = await _setup("brute_force")
    out = await engine.start(prepared.incident, _rt(engine, prepared, store), "inv")
    top = out["report"]["top_hypothesis"]
    assert (top["category"], top["component"]) == ("brute_force_auth", "198.51.100.200")
    assert out["report"]["domain"] == "security"
    net = [e for e in out["evidence"].values() if e["signal"] == "network"]
    assert net and all(e["references"] for e in net)
