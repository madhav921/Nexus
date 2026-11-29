"""Reproducible incident benchmark.

Compares three approaches on the same seeded telemetry:
  1. ``direct_log``  — direct log analysis: most frequent error signature decides (LLM-backed when configured)
  2. ``rag``         — retrieval-only: category of the most similar historical incident (LLM-backed when configured)
  3. ``nexus``       — full multi-signal agentic investigation

Deterministic metrics are computed exactly from ground truth. Results are produced by running the code —
nothing here is hand-entered. Note: scenarios come from Nexus' own simulator, so absolute numbers reflect
separability of simulated faults and are NOT an estimate of real-world accuracy.
"""

from __future__ import annotations

import json
import logging
import statistics
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from nexus.application.engine import InvestigationEngine
from nexus.config import Settings
from nexus.domain.investigation import IncidentCategory
from nexus.domain.ports import LogQuery, TelemetryGateway
from nexus.domain.telemetry import Severity
from nexus.infrastructure.telemetry.memory_store import MemoryTelemetryStore
from nexus.intelligence.log_patterns import LogPatternAnalyzer, error_signature
from nexus.intelligence.signatures import tags_for
from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
from nexus.knowledge.seed import seed_knowledge
from nexus.providers.interfaces import ChatMessage
from nexus.providers.registry import ModelRegistry
from nexus.security.prompt_safety import SYSTEM_GUARD, wrap_untrusted
from nexus.simulation.generator import ScenarioSpec
from nexus.simulation.harness import prepare, simulation_hooks
from nexus.simulation.scenarios import CATALOG, CONTROL_CATALOG, HARD_CATALOG
from nexus.simulation.topology import edges

log = logging.getLogger(__name__)
TENANT = "benchmark"

TAG_TO_CATEGORY = {
    "db_pool": "db_connection_exhaustion",
    "oom": "memory_leak",
    "crash": "service_crash",
    "cache": "cache_failure",
    "queue": "queue_consumer_lag",
    "config": "config_error",
    "timeout": "dependency_timeout",
    "null_ref": "deployment_regression",
    "saturation": "cpu_saturation",
    "conn_refused": "service_crash",
}


class Guess(BaseModel):
    category: IncidentCategory
    component: str


@dataclass
class CaseResult:
    scenario_id: str
    approach: str
    expected: tuple[str, str]
    ranked: list[tuple[str, str]]
    confidence: str | None
    classified: str | None
    evidence_precision: float | None
    retrieval_hit: bool | None
    completed: bool
    latency_s: float
    tokens: int
    cost_usd: float
    verification: str | None
    tool_calls: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def rank(self) -> int | None:
        return self.ranked.index(self.expected) + 1 if self.expected in self.ranked else None


def _match_component(ev: dict[str, Any], spec: ScenarioSpec) -> bool:
    comp = spec.expected_component
    return comp in (ev.get("service"), ev.get("host"), ev.get("data", {}).get("dependency")) or (
        ev.get("service") in spec.expected_affected and ev.get("signal") != "change"
    )


async def _error_events(
    gw: TelemetryGateway, spec: ScenarioSpec, start: datetime, end: datetime
) -> list[Any]:
    return await gw.logs.search_logs(
        LogQuery(tenant_id=TENANT, start=start, end=end, min_severity=Severity.WARNING, limit=5000)
    )


async def run_direct_log(
    gw: TelemetryGateway, spec: ScenarioSpec, inc: Any, models: ModelRegistry
) -> CaseResult:
    t0 = time.perf_counter()
    events = await _error_events(gw, spec, inc.window_start, inc.window_end)
    llm = models.client("investigation")
    tokens0 = models.tracker.total_tokens
    ranked: list[tuple[str, str]] = []
    if llm is not None and events:
        sample = [
            {"ts": e.timestamp.isoformat(), "service": e.service or e.src_ip, "msg": e.message[:300]}
            for e in events[:150]
        ]
        try:
            g = await llm.structured(
                [
                    ChatMessage(
                        role="system",
                        content=SYSTEM_GUARD + " Identify the root cause "
                        "category and the component (service, or source IP for security).",
                    ),
                    ChatMessage(role="user", content=wrap_untrusted("logs", sample)),
                ],
                Guess,
            )
            ranked = [(g.category.value, g.component)]
        except Exception as exc:
            log.warning("direct LLM baseline failed: %s", exc)
    if not ranked:
        LogPatternAnalyzer().mine(events)
        groups = Counter(error_signature(e) for e in events if e.severity and e.severity >= Severity.ERROR)
        for sig, _ in groups.most_common(5):
            svc = sig.split("|")[0]
            sample_msg = next(e.message for e in events if error_signature(e) == sig)
            tags = tags_for(sample_msg)
            cat = next((TAG_TO_CATEGORY[t] for t in TAG_TO_CATEGORY if t in tags), "unknown")
            if (cat, svc) not in ranked:
                ranked.append((cat, svc))
    return CaseResult(
        spec.scenario_id,
        "direct_log",
        (spec.expected_category, spec.expected_component),
        ranked[:5],
        None,
        ranked[0][0] if ranked else None,
        None,
        None,
        True,
        time.perf_counter() - t0,
        models.tracker.total_tokens - tokens0,
        0.0,
        None,
    )


async def run_rag(
    gw: TelemetryGateway, kb: KnowledgeBase, spec: ScenarioSpec, inc: Any, models: ModelRegistry
) -> CaseResult:
    t0 = time.perf_counter()
    events = await _error_events(gw, spec, inc.window_start, inc.window_end)
    errs = [e for e in events if e.severity and e.severity >= Severity.ERROR] or events
    top_service = Counter(e.service or e.src_ip for e in errs).most_common(1)
    comp = top_service[0][0] if top_service else "unknown"
    query = " ".join(dict.fromkeys(e.message[:200] for e in errs[:30]))[:1900] or inc.title
    similar = await kb.search_incidents(TENANT, query, k=5)
    ranked = [(s.root_cause_category or "unknown", comp) for s in similar]
    ranked = list(dict.fromkeys(ranked))
    hit = any(s.root_cause_category == spec.expected_category for s in similar[:5])
    return CaseResult(
        spec.scenario_id,
        "rag",
        (spec.expected_category, spec.expected_component),
        ranked[:5],
        None,
        ranked[0][0] if ranked else None,
        None,
        hit,
        True,
        time.perf_counter() - t0,
        0,
        0.0,
        None,
    )


async def run_nexus(
    settings: Settings,
    store: MemoryTelemetryStore,
    gw: TelemetryGateway,
    kb: KnowledgeBase,
    models: ModelRegistry,
    spec: ScenarioSpec,
    prepared: Any,
) -> CaseResult:
    engine = InvestigationEngine(settings, gw, kb, models, static_topology=edges())
    executor, post_action, clock = simulation_hooks(prepared, store, TENANT)
    rt = engine.runtime(
        TENANT,
        "benchmark",
        "admin",
        spec.scenario_id,
        post_action=post_action,
        auto_approve=True,
        clock=clock,
        executor=executor,
    )
    t0 = time.perf_counter()
    tokens0, cost0 = models.tracker.total_tokens, models.tracker.total_cost
    try:
        out = await engine.start(prepared.incident, rt, spec.scenario_id)
    except Exception as exc:
        return CaseResult(
            spec.scenario_id,
            "nexus",
            (spec.expected_category, spec.expected_component),
            [],
            None,
            None,
            None,
            None,
            False,
            time.perf_counter() - t0,
            0,
            0.0,
            None,
            error=str(exc)[:300],
        )
    rep = out.get("report") or {}
    hyps = [h for h in rep.get("hypotheses", []) if h["status"] != "rejected"]
    ranked = [(h["category"], h["component"]) for h in hyps]
    top = rep.get("top_hypothesis")
    evidence = out.get("evidence", {})
    precision = None
    if top and top.get("supporting_evidence"):
        sup = [
            evidence[e]
            for e in top["supporting_evidence"]
            if e in evidence and evidence[e]["signal"] != "historical"
        ]
        precision = round(sum(_match_component(e, spec) for e in sup) / len(sup), 3) if sup else None
    hist = [e for e in evidence.values() if e["signal"] == "historical"]
    retrieval_hit = (
        any(e["data"].get("root_cause_category") == spec.expected_category for e in hist) if hist else False
    )
    return CaseResult(
        spec.scenario_id,
        "nexus",
        (spec.expected_category, spec.expected_component),
        ranked[:8],
        top["confidence"] if top else None,
        rep.get("category"),
        precision,
        retrieval_hit,
        bool(rep) and not out.get("errors"),
        time.perf_counter() - t0,
        models.tracker.total_tokens - tokens0,
        round(models.tracker.total_cost - cost0, 6),
        (rep.get("verification") or {}).get("outcome"),
        tool_calls=rt.tool_ctx.budget.calls,
        notes=list(out.get("errors") or []),
    )


def _summarize(results: list[CaseResult], approach: str, controls: set[str]) -> dict[str, Any]:
    rs = [r for r in results if r.approach == approach]
    faults = [r for r in rs if r.scenario_id not in controls]
    ctrl = [r for r in rs if r.scenario_id in controls]
    n = len(faults) or 1
    ranks = [r.rank for r in faults]
    strong = {"high", "medium"}
    wrong_strong = [
        r
        for r in faults
        if r.ranked and r.ranked[0] != r.expected and (r.confidence in strong or approach != "nexus")
    ]
    fp = [r for r in ctrl if r.ranked and (r.confidence in strong if approach == "nexus" else True)]
    prec = [r.evidence_precision for r in faults if r.evidence_precision is not None]
    ret = [r.retrieval_hit for r in faults if r.retrieval_hit is not None]
    verifiable = [r for r in faults if r.verification is not None]
    return {
        "approach": approach,
        "scenarios": len(faults),
        "controls": len(ctrl),
        "root_cause_top1": round(sum(1 for k in ranks if k == 1) / n, 3),
        "root_cause_recall_at_3": round(sum(1 for k in ranks if k and k <= 3) / n, 3),
        "mrr": round(sum(1 / k for k in ranks if k) / n, 3),
        "classification_accuracy": round(sum(1 for r in faults if r.classified == r.expected[0]) / n, 3),
        "evidence_precision": round(statistics.mean(prec), 3) if prec else None,
        "unsupported_causal_attribution_rate": round(len(wrong_strong) / n, 3),
        "investigation_completion_rate": round(sum(r.completed for r in rs) / (len(rs) or 1), 3),
        "retrieval_recall_at_5": round(sum(ret) / len(ret), 3) if ret else None,
        "false_positive_rate": round(len(fp) / len(ctrl), 3) if ctrl else None,
        "latency_p50_s": round(statistics.median(r.latency_s for r in rs), 3) if rs else None,
        "latency_p95_s": round(sorted(r.latency_s for r in rs)[int(0.95 * (len(rs) - 1))], 3) if rs else None,
        "tokens_per_investigation": round(statistics.mean(r.tokens for r in rs), 1) if rs else 0,
        "cost_per_investigation_usd": round(statistics.mean(r.cost_usd for r in rs), 6) if rs else 0,
        "remediation_verification_success": (
            round(sum(r.verification == "recovered" for r in verifiable) / len(verifiable), 3)
            if verifiable
            else None
        ),
    }


async def run_benchmark(
    settings: Settings,
    tiers: tuple[str, ...] = ("standard", "hard", "control"),
    approaches: tuple[str, ...] = ("direct_log", "rag", "nexus"),
    limit: int | None = None,
    scenario_ids: list[str] | None = None,
) -> dict[str, Any]:
    pool = {"standard": CATALOG, "hard": HARD_CATALOG, "control": CONTROL_CATALOG}
    specs = [s for t in tiers for s in pool[t]]
    if scenario_ids:
        specs = [s for s in specs if s.scenario_id in scenario_ids]
    if limit:
        specs = specs[:limit]
    models = ModelRegistry(settings)
    kb = KnowledgeBase(MemoryKnowledgeStore(), models.embedder)
    await seed_knowledge(kb, TENANT)
    results: list[CaseResult] = []
    t_start = time.perf_counter()
    for spec in specs:
        store = MemoryTelemetryStore()
        gw = TelemetryGateway(store, store, store, store)
        prepared = await prepare(spec, store, TENANT, f"inc-{spec.scenario_id}")
        if "direct_log" in approaches:
            results.append(await run_direct_log(gw, spec, prepared.incident, models))
        if "rag" in approaches:
            results.append(await run_rag(gw, kb, spec, prepared.incident, models))
        if "nexus" in approaches:
            results.append(await run_nexus(settings, store, gw, kb, models, spec, prepared))
    controls = {s.scenario_id for s in CONTROL_CATALOG}
    per_tier = {}
    for tier in tiers:
        ids = {s.scenario_id for s in pool[tier]}
        per_tier[tier] = (
            {a: _summarize([r for r in results if r.scenario_id in ids], a, controls) for a in approaches}
            if tier != "control"
            else None
        )
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "duration_s": round(time.perf_counter() - t_start, 2),
        "mode": "deterministic" if settings.deterministic_mode else f"llm:{settings.investigation_model}",
        "tiers": list(tiers),
        "scenario_count": len(specs),
        "summary": {a: _summarize(results, a, controls) for a in approaches},
        "per_tier": {k: v for k, v in per_tier.items() if v},
        "cases": [{**r.__dict__, "rank": r.rank} for r in results],
        "disclaimer": (
            "Scenarios are generated by the Nexus fault-injection simulator. Numbers measure how well each "
            "approach separates simulated faults and are not an estimate of production accuracy."
        ),
    }


def write_report(report: dict[str, Any], out_dir: str | Path = "reports") -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jpath = out / "benchmark.json"
    jpath.write_text(json.dumps(report, indent=1, default=str))
    keys = [
        "root_cause_top1",
        "root_cause_recall_at_3",
        "mrr",
        "classification_accuracy",
        "evidence_precision",
        "unsupported_causal_attribution_rate",
        "false_positive_rate",
        "retrieval_recall_at_5",
        "investigation_completion_rate",
        "remediation_verification_success",
        "latency_p50_s",
        "tokens_per_investigation",
        "cost_per_investigation_usd",
    ]
    approaches = list(report["summary"])
    lines = [
        f"# Nexus benchmark ({report['mode']})",
        "",
        f"Generated {report['generated_at']} — "
        f"{report['scenario_count']} scenarios, {report['duration_s']}s.",
        "",
        f"> {report['disclaimer']}",
        "",
        "| metric | " + " | ".join(approaches) + " |",
        "|---|" + "---|" * len(approaches),
    ]
    for k in keys:
        lines.append(f"| {k} | " + " | ".join(str(report["summary"][a].get(k)) for a in approaches) + " |")
    for tier, summ in report["per_tier"].items():
        lines += [
            "",
            f"## Tier: {tier}",
            "",
            "| metric | " + " | ".join(approaches) + " |",
            "|---|" + "---|" * len(approaches),
        ]
        for k in keys[:6]:
            lines.append(f"| {k} | " + " | ".join(str(summ[a].get(k)) for a in approaches) + " |")
    misses = [
        c
        for c in report["cases"]
        if c["approach"] == "nexus" and c["expected"][0] != "none" and c["rank"] != 1
    ]
    if misses:
        lines += ["", "## Nexus misses (top-1)", ""] + [
            f"- `{c['scenario_id']}` → rank {c['rank']}, top: {c['ranked'][:2]}" for c in misses
        ]
    mpath = out / "benchmark.md"
    mpath.write_text("\n".join(lines) + "\n")
    return jpath, mpath
