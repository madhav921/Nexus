#!/usr/bin/env python
"""Regenerate the investigation bundled with the UI (frontend/src/sample/investigation.json).

    python scripts/build_sample_investigation.py

Runs the real deterministic engine on one simulated scenario, up to the human-approval gate, and stores the
report plus the evidence it cites. The home page shows it, labelled as a sample, without calling the API.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nexus.application.engine import InvestigationEngine  # noqa: E402
from nexus.config import Settings  # noqa: E402
from nexus.domain.ports import TelemetryGateway  # noqa: E402
from nexus.infrastructure.telemetry.memory_store import MemoryTelemetryStore  # noqa: E402
from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore  # noqa: E402
from nexus.knowledge.seed import seed_knowledge  # noqa: E402
from nexus.providers.registry import ModelRegistry  # noqa: E402
from nexus.simulation.harness import prepare  # noqa: E402
from nexus.simulation.scenarios import get_scenario  # noqa: E402
from nexus.simulation.topology import edges  # noqa: E402

SCENARIO = "database_connection_exhaustion"
OUT = ROOT / "frontend" / "src" / "sample" / "investigation.json"
EVIDENCE_FIELDS = (
    "evidence_id",
    "signal",
    "kind",
    "agent",
    "summary",
    "service",
    "timestamp",
    "tags",
    "score",
)


async def build() -> dict[str, Any]:
    settings = Settings(_env_file=None, jwt_secret="sample-build-only-" + "x" * 32)  # type: ignore[call-arg]
    store = MemoryTelemetryStore()
    models = ModelRegistry(settings)
    kb = KnowledgeBase(MemoryKnowledgeStore(), models.embedder)
    await seed_knowledge(kb, "sample")
    prepared = await prepare(
        get_scenario(SCENARIO), store, "sample", "inc-sample", start=datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    )
    engine = InvestigationEngine(
        settings, TelemetryGateway(store, store, store, store), kb, models, static_topology=edges()
    )
    rt = engine.runtime("sample", "sample", "admin", "sample")
    out = await engine.start(prepared.incident, rt, "sample")
    report = {**out["report"], "remediation": out.get("remediation")}
    report["hypotheses"] = report["hypotheses"][:3]
    cited = {
        e
        for h in report["hypotheses"]
        for k in ("supporting_evidence", "contradicting_evidence")
        for e in h[k]
    }
    evidence = [
        {
            **{k: ev.get(k) for k in EVIDENCE_FIELDS},
            "references": (ev.get("references") or [])[:3],
            "data": {},
        }
        for eid, ev in out["evidence"].items()
        if eid in cited
    ]
    return {
        "scenario": SCENARIO,
        "tool_calls": rt.tool_ctx.budget.calls,
        "report": report,
        "evidence": evidence,
    }


if __name__ == "__main__":
    data = json.loads(json.dumps(asyncio.run(build()), default=str))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    top = data["report"]["top_hypothesis"]
    print(f"{OUT.relative_to(ROOT)}: {top['category']} @ {top['component']} ({OUT.stat().st_size} bytes)")
