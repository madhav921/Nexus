"""Astronomy Shop live-mode smoke test: real demo telemetry -> Nexus collector -> backends -> Nexus investigation.

Run after ``scripts/astronomy_shop.sh up`` with the Nexus observability backends published on localhost
(``infrastructure/ci/docker-compose.live.yml``) and some load-generator traffic flowing::

    python scripts/astronomy_shop_smoke.py telemetry
    python scripts/astronomy_shop_smoke.py investigate --fault-start 2026-01-01T12:00:00Z --expect payment

``telemetry`` checks that the Astronomy Shop's own logs, traces and span metrics are readable through Nexus' live
adapters. ``investigate`` runs a full Nexus investigation in live mode (``NEXUS_TELEMETRY_BACKEND=live``) over a
window that starts before the fault was enabled, prints the report and checks the top hypothesis' component.
Nothing is injected by this script: the fault comes from the demo's own feature flags (flagd).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexus.domain.ports import LogQuery
from nexus.infrastructure.telemetry.live_stores import (
    OpenSearchLogStore,
    PrometheusMetricStore,
    TempoTraceStore,
)

OPENSEARCH = os.environ.get("NEXUS_OPENSEARCH_URL", "http://localhost:9200")
PROMETHEUS = os.environ.get("NEXUS_PROMETHEUS_URL", "http://localhost:9090")
TEMPO = os.environ.get("NEXUS_TEMPO_URL", "http://localhost:3200")
INDEX = os.environ.get("NEXUS_OPENSEARCH_INDEX", "nexus-logs-*")
SERVICES = ("frontend", "checkout", "payment", "cart", "product-catalog")


async def check_telemetry(minutes: int) -> int:
    end = datetime.now(UTC)
    start = end - timedelta(minutes=minutes)
    logs = OpenSearchLogStore(OPENSEARCH, INDEX)
    metrics = PrometheusMetricStore(PROMETHEUS, step_seconds=15)
    traces = TempoTraceStore(TEMPO)
    results: dict[str, bool] = {}
    try:
        events = await logs.search_logs(LogQuery(tenant_id="demo", start=start, end=end, limit=500))
        log_services = sorted({e.service for e in events if e.service})
        print(f"opensearch: {len(events)} events from {log_services}")
        results["logs.demo_services"] = len(set(log_services) & set(SERVICES)) >= 2
        for svc in ("checkout", "frontend"):
            spans = await traces.find_spans("demo", start, end, service=svc)
            print(f"tempo: {svc}: {len(spans)} spans, e.g. {[s.name for s in spans[:3]]}")
            results[f"traces.{svc}"] = bool(spans) and all(s.service == svc for s in spans)
            rate = await metrics.query_metric("demo", "request_rate", start, end, svc)
            peak = max((p.value for p in rate), default=0.0)
            print(f"prometheus: {svc} request_rate {len(rate)} pts, max {peak:.3f}/s")
            results[f"metrics.{svc}.request_rate"] = peak > 0
    finally:
        for c in (logs.client, metrics.client, traces.client):
            await c.aclose()
    for name, ok in results.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(results.values()) else 1


async def investigate(fault_start: datetime, before_min: int, expect: str | None) -> int:
    from nexus.application.container import build_container
    from nexus.application.render import report_markdown
    from nexus.config import get_settings
    from nexus.domain.investigation import IncidentContext
    from nexus.knowledge.seed import seed_knowledge

    settings = get_settings()
    if settings.telemetry_backend != "live":
        print("set NEXUS_TELEMETRY_BACKEND=live")
        return 2
    c = await build_container(settings)
    try:
        await seed_knowledge(c.knowledge, "demo")
        inc = IncidentContext(
            incident_id="astronomy-shop-smoke",
            tenant_id="demo",
            title="Astronomy Shop: checkout errors reported",
            window_start=fault_start - timedelta(minutes=before_min),
            window_end=datetime.now(UTC),
        )
        rt = c.engine.runtime("demo", "astronomy-smoke", "admin", "astronomy-shop-smoke")
        out = await c.engine.start(inc, rt, "astronomy-shop-smoke")
        report = out["report"]
        evidence = out.get("evidence") or {}
        print(f"evidence collected: {len(evidence)} items")
        for eid, item in list(evidence.items())[:40]:
            print(f"  {eid}: {json.dumps(item, default=str)[:300]}")
        print(report_markdown({**report, "remediation": out.get("remediation")}, out.get("evidence")))
    finally:
        await c.close()
    top = report.get("top_hypothesis") or {}
    print(
        f"top hypothesis: {top.get('category')} @ {top.get('component')}; "
        f"symptoms: {report.get('symptom_services')}; affected: {report.get('affected_services')}"
    )
    if expect and top.get("component") != expect:
        print(f"FAIL  expected top hypothesis component '{expect}'")
        return 1
    print("PASS  investigation" + (f" (top hypothesis component == {expect})" if expect else ""))
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("telemetry")
    t.add_argument("--minutes", type=int, default=10)
    i = sub.add_parser("investigate")
    i.add_argument("--fault-start", required=True, type=datetime.fromisoformat)
    i.add_argument("--before-min", type=int, default=8, help="minutes of pre-fault baseline in the window")
    i.add_argument("--expect", help="expected component of the top hypothesis, e.g. payment")
    a = p.parse_args()
    if a.cmd == "telemetry":
        return asyncio.run(check_telemetry(a.minutes))
    fs = a.fault_start if a.fault_start.tzinfo else a.fault_start.replace(tzinfo=UTC)
    return asyncio.run(investigate(fs, a.before_min, a.expect))


if __name__ == "__main__":
    raise SystemExit(main())
