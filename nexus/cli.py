"""Nexus command-line interface.

Daily use without any infrastructure:
    nexus analyze app.log other.jsonl --service checkout        # investigate your own logs, print a report
    nexus analyze --source zeek conn.log dns.log                  # network logs
    nexus demo --scenario database_connection_exhaustion          # simulated incident end-to-end

Platform operations:
    nexus serve | migrate | create-admin | import | benchmark | mcp
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

from nexus.config import Settings, get_settings

TENANT = "local"


def _engine_for_memory(settings: Settings) -> tuple[Any, Any, Any, Any]:
    from nexus.application.container import load_topology
    from nexus.application.engine import InvestigationEngine
    from nexus.domain.ports import TelemetryGateway
    from nexus.infrastructure.telemetry.memory_store import MemoryTelemetryStore
    from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
    from nexus.providers.registry import ModelRegistry

    store = MemoryTelemetryStore()
    gw = TelemetryGateway(store, store, store, store)
    models = ModelRegistry(settings)
    kb = KnowledgeBase(MemoryKnowledgeStore(), models.embedder)
    return (
        InvestigationEngine(
            settings, gw, kb, models, static_topology=load_topology(settings.static_topology)
        ),
        store,
        kb,
        models,
    )


def _detect_window(events: list[Any]) -> tuple[Any, Any]:
    """Pick the incident window: first sustained rise of error-level events, else the last quarter of the data."""
    from nexus.domain.telemetry import Severity

    ts = sorted(e.timestamp for e in events)
    start, end = ts[0], ts[-1]
    span = end - start
    per_min = Counter(
        e.timestamp.replace(second=0, microsecond=0)
        for e in events
        if e.severity is not None and e.severity >= Severity.ERROR
    )
    if per_min and span > timedelta(minutes=10):
        minutes = sorted(per_min)
        counts = [per_min[m] for m in minutes]
        median = sorted(counts)[len(counts) // 2]
        for i, m in enumerate(minutes):
            if counts[i] >= max(3, 3 * median) and all(
                per_min.get(m + timedelta(minutes=k), 0) > 0 for k in (1, 2)
            ):
                return max(start + span / 3, m - timedelta(minutes=5)), end
    return end - max(span / 4, timedelta(minutes=5)), end


async def cmd_analyze(args: argparse.Namespace) -> int:
    from nexus.application.render import report_markdown
    from nexus.domain.investigation import Domain, IncidentContext
    from nexus.ingestion.registry import get_source
    from nexus.knowledge.seed import seed_knowledge
    from nexus.simulation.harness import write_result

    settings = get_settings()
    engine, store, kb, _ = _engine_for_memory(settings)
    await seed_knowledge(kb, TENANT)
    total: dict[str, int] = Counter()
    for f in args.files:
        path = Path(f)
        if not path.is_file():
            print(f"not a file: {f}", file=sys.stderr)
            return 2
        opts: dict[str, Any] = {"file_name": path.name, "source_name": path.name}
        if args.service:
            opts["service"] = args.service
        if args.dataset:
            opts["dataset"] = args.dataset
        if args.source == "zeek":
            opts["log_type"] = path.stem.split(".")[0]
        with path.open(encoding="utf-8", errors="replace") as fh:
            result = get_source(args.source).parse_lines(fh, **opts)
        total.update(await write_result(store, TENANT, result))
    events = store.events[TENANT]
    if not events:
        print("no parseable events found", file=sys.stderr)
        return 1
    w0, w1 = _detect_window(events)
    print(
        f"ingested {dict(total)}; investigating window {w0.isoformat()} → {w1.isoformat()}", file=sys.stderr
    )
    domain = Domain.SECURITY if args.source in ("zeek", "suricata", "cicids2017") else None
    inc = IncidentContext(
        incident_id="local",
        tenant_id=TENANT,
        title=args.title,
        window_start=w0,
        window_end=w1,
        services_hint=[args.service] if args.service else [],
        domain_hint=domain,
    )
    rt = engine.runtime(TENANT, "cli", "admin", "local")
    out = await engine.start(inc, rt, "local")
    text = report_markdown({**out["report"], "remediation": out.get("remediation")}, out.get("evidence"))
    if args.json:
        print(json.dumps({"report": out["report"], "evidence": out.get("evidence")}, default=str, indent=1))
    else:
        print(text)
    return 0


async def cmd_demo(args: argparse.Namespace) -> int:
    from nexus.application.render import report_markdown
    from nexus.knowledge.seed import seed_knowledge
    from nexus.simulation.harness import prepare, simulation_hooks
    from nexus.simulation.scenarios import ALIASES, get_scenario

    settings = get_settings()
    if args.list:
        print("\n".join(f"{k:35s} -> {v}" for k, v in ALIASES.items()))
        return 0
    engine, store, kb, _ = _engine_for_memory(settings)
    await seed_knowledge(kb, TENANT)
    spec = get_scenario(args.scenario)
    prepared = await prepare(spec, store, TENANT, "demo")
    print(f"generated telemetry for '{spec.scenario_id}': {prepared.counts}", file=sys.stderr)
    executor, post_action, clock = simulation_hooks(prepared, store, TENANT)

    async def progress(stage: str, message: str, payload: dict[str, Any]) -> None:
        print(f"  [{stage}] {message}", file=sys.stderr)

    rt = engine.runtime(
        TENANT,
        "demo-cli",
        "admin",
        "demo",
        progress=progress,
        post_action=post_action,
        clock=clock,
        executor=executor,
    )
    out = await engine.start(prepared.incident, rt, "demo")
    if out.get("__interrupt__"):
        actions = out["remediation"]["actions"]
        print("\nProposed remediation (requires approval):", file=sys.stderr)
        for i, a in enumerate(actions):
            print(
                f"  [{i}] {a['action_type']} on {a['target']} (risk {a['risk']}) — {a['expected_result']}",
                file=sys.stderr,
            )
        choice = args.approve
        if choice is None and sys.stdin.isatty():
            raw = input("Approve which action? index, or 'n' to reject all: ").strip()
            choice = raw
        decisions = {a["action_id"]: "rejected" for a in actions}
        if choice not in (None, "n", ""):
            decisions[actions[int(choice)]["action_id"]] = "approved"
        out = await engine.resume("demo", rt, {"decisions": decisions})
    print(report_markdown(out["report"], out.get("evidence")))
    print(
        f"\nexpected root cause (ground truth): {spec.expected_category} @ {spec.expected_component}",
        file=sys.stderr,
    )
    return 0


async def cmd_benchmark(args: argparse.Namespace) -> int:
    from nexus.evaluation.benchmark import run_benchmark, write_report

    report = await run_benchmark(
        get_settings(), tiers=tuple(args.tiers), approaches=tuple(args.approaches), limit=args.limit
    )
    j, m = write_report(report, args.out)
    print(m.read_text())
    print(f"wrote {j} and {m}", file=sys.stderr)
    return 0


def cmd_eval_openrca2(args: argparse.Namespace) -> int:
    from nexus.evaluation.openrca2 import render_summary, run, write_results

    report = run(args.split, args.limit, tuple(args.approaches), args.workers, args.cache_dir)
    path = write_results(report, args.out)
    print(render_summary(report))
    print(f"wrote {path}", file=sys.stderr)
    return 0


def cmd_eval_iot23(args: argparse.Namespace) -> int:
    from nexus.evaluation.iot23 import render_summary, run, write_results

    report = run(args.split, args.workers)
    path = write_results(report, args.out)
    print(render_summary(report))
    print(f"wrote {path}", file=sys.stderr)
    return 0


def cmd_eval_cicids(args: argparse.Namespace) -> int:
    from nexus.evaluation.cicids import evaluate_files, write_cicids_report

    paths = [Path(f) for f in args.files]
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        print(f"not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    report = evaluate_files(paths, window_minutes=args.window_minutes, limit=args.limit)
    j, m = write_cicids_report(report, args.out)
    print(m.read_text())
    print(f"wrote {j} and {m}", file=sys.stderr)
    return 0


async def cmd_create_admin(args: argparse.Namespace) -> int:
    from nexus.application.services import build_services

    password = os.environ.get("NEXUS_ADMIN_PASSWORD") or getpass.getpass("Admin password (min 12 chars): ")
    settings = get_settings().model_copy(update={"allow_registration": True})
    svc = await build_services(settings)
    try:
        p = await svc.auth.register(args.email, password, args.organisation)
        print(json.dumps({"user_id": p.user_id, "tenant_id": p.tenant_id, "role": p.role}))
        if args.seed:
            from nexus.application.auth_service import Principal

            print(json.dumps(await svc.knowledge.seed(Principal(p.user_id, p.tenant_id, "admin"))))
    finally:
        await svc.container.close()
    return 0


async def cmd_import(args: argparse.Namespace) -> int:
    from nexus.application.container import build_container
    from nexus.ingestion.loghub import load_hdfs_labels
    from nexus.ingestion.registry import get_source
    from nexus.simulation.harness import write_result

    c = await build_container(get_settings())
    try:
        opts: dict[str, Any] = {"file_name": Path(args.file).name, "limit": args.limit}
        if args.dataset:
            opts["dataset"] = args.dataset
        if args.labels:
            opts["labels"] = load_hdfs_labels(args.labels)
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            result = get_source(args.source).parse_lines(fh, **opts)
        counts = await write_result(c.store, args.tenant, result)
        print(json.dumps(counts))
    finally:
        await c.close()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "nexus.api.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
    )
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="nexus", description="Network Event eXamination and Understanding System"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="investigate local log files (no infrastructure needed)")
    a.add_argument("files", nargs="+")
    a.add_argument(
        "--source",
        default="generic",
        choices=["generic", "opentelemetry", "loghub", "zeek", "suricata", "cicids2017"],
    )
    a.add_argument("--service")
    a.add_argument("--dataset", help="LogHub dataset name (HDFS, BGL, Spark, Zookeeper)")
    a.add_argument("--title", default="Investigation of local logs")
    a.add_argument("--json", action="store_true")

    d = sub.add_parser("demo", help="run a simulated incident end-to-end")
    d.add_argument("--scenario", default="database_connection_exhaustion")
    d.add_argument("--approve", help="action index to approve non-interactively, or 'n'")
    d.add_argument("--list", action="store_true")

    b = sub.add_parser("benchmark", help="run the evaluation benchmark")
    b.add_argument(
        "--tiers", nargs="+", default=["standard", "hard", "control"], choices=["standard", "hard", "control"]
    )
    b.add_argument(
        "--approaches",
        nargs="+",
        default=["direct_log", "rag", "nexus"],
        choices=["direct_log", "rag", "nexus"],
    )
    b.add_argument("--limit", type=int)
    b.add_argument("--out", default="reports")

    ev = sub.add_parser(
        "eval-cicids", help="flow-level detection metrics on labelled CIC-IDS2017 CSVs (offline)"
    )
    ev.add_argument("files", nargs="+", help="GeneratedLabelledFlows CSV files (with Source/Destination IP)")
    ev.add_argument("--window-minutes", type=int, default=5)
    ev.add_argument("--limit", type=int, default=0, help="max flows per file (0 = all)")
    ev.add_argument("--out", default="reports")

    eo = sub.add_parser("eval-openrca2", help="run Nexus and a baseline on the public OpenRCA 2.0 benchmark")
    eo.add_argument("--split", choices=["dev", "test"], default="dev")
    eo.add_argument("--limit", type=int, default=None, help="number of cases (default: the whole split)")
    eo.add_argument(
        "--approaches",
        nargs="+",
        default=["baseline", "nexus_no_callpath", "nexus"],
        choices=["baseline", "nexus_no_callpath", "nexus"],
    )
    eo.add_argument("--workers", type=int, default=2)
    eo.add_argument("--cache-dir", default=None, help="Hugging Face cache directory")
    eo.add_argument("--out", default="reports")

    ei = sub.add_parser("eval-iot23", help="score the network analytics on IoT-23 (labelled Zeek logs)")
    ei.add_argument("--split", choices=["dev", "test"], default="dev")
    ei.add_argument("--workers", type=int, default=2)
    ei.add_argument("--out", default="reports")

    ca = sub.add_parser("create-admin", help="create an admin user and tenant (password from prompt or env)")
    ca.add_argument("--email", required=True)
    ca.add_argument("--organisation", default="Nexus")
    ca.add_argument("--seed", action="store_true", help="also load sample runbooks/historical incidents")

    im = sub.add_parser("import", help="import a dataset file into the Nexus database")
    im.add_argument(
        "source", choices=["loghub", "zeek", "suricata", "cicids2017", "generic", "changes", "prometheus"]
    )
    im.add_argument("--file", required=True)
    im.add_argument("--tenant", required=True)
    im.add_argument("--dataset")
    im.add_argument("--labels", help="HDFS anomaly_label.csv")
    im.add_argument("--limit", type=int, default=0)

    s = sub.add_parser("serve", help="run the API server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    sub.add_parser("migrate", help="apply database migrations")
    sub.add_parser("mcp", help="run the MCP server on stdio")

    args = p.parse_args(argv)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "migrate":
        return cmd_migrate(args)
    if args.cmd == "eval-cicids":
        return cmd_eval_cicids(args)
    if args.cmd == "eval-iot23":
        return cmd_eval_iot23(args)
    if args.cmd == "eval-openrca2":
        return cmd_eval_openrca2(args)
    if args.cmd == "mcp":
        from nexus.mcp_server.server import main as mcp_main

        sys.argv = ["nexus-mcp"]
        mcp_main()
        return 0
    if args.cmd in ("analyze", "demo"):
        import logging

        logging.basicConfig(level=logging.WARNING)
    handler = {
        "analyze": cmd_analyze,
        "demo": cmd_demo,
        "benchmark": cmd_benchmark,
        "create-admin": cmd_create_admin,
        "import": cmd_import,
    }[args.cmd]
    return asyncio.run(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
