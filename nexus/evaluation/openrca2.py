"""Nexus on OpenRCA 2.0, a public root-cause benchmark with injected faults in three microservice systems.

Dataset: https://huggingface.co/datasets/anon-ops/ops-lite (Apache-2.0 on the card), described in
arXiv:2606.27154. Scoring: the unmodified ``evaluate_v2`` of the authors' ``rcabench-platform`` package.

Isolation: an investigation receives only telemetry built from the ten parquet files of a case. ``env.json``,
``injection.json``, ``label.json``, ``causal_graph.json``, the manifest and the case name (which often spells out the
fault) stay on the scoring side. ``AgentView`` enforces it and ``tests/unit/test_openrca2.py`` checks it.

Install the extra first: ``pip install -e ".[openrca2]"``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np

from nexus.domain.investigation import Domain, IncidentContext
from nexus.domain.ports import TelemetryGateway
from nexus.domain.telemetry import CanonicalEvent, MetricPoint, Severity, Span, SpanStatus
from nexus.infrastructure.telemetry.memory_store import MemoryTelemetryStore
from nexus.ingestion.base import IngestResult
from nexus.intelligence.call_analysis import EXTERNAL, STALL_MS
from nexus.intelligence.topology import ServiceGraph

DATASET = "anon-ops/ops-lite"
REVISION = "581eba39d0bfd2d397eded6cd7cbe3303255521a"
SPLIT_SALT = "nexus-openrca2-v1:"
DEV_FRACTION = 0.35
TENANT = "openrca2"
SOURCE = "openrca2"

SIGNALS = ("traces", "metrics", "metrics_sum", "metrics_histogram", "logs")
AGENT_FILES = frozenset(f"{w}_{s}.parquet" for w in ("normal", "abnormal") for s in SIGNALS)
# Traffic generators are not services of the system under test (scorer contract).
LOAD_GENERATORS = frozenset({"loadgenerator", "load-generator", "locust", "wrk2", "dsb-wrk2", "k6"})
BUCKET_S = 10
APPROACHES = ("baseline", "nexus_no_callpath", "nexus")


# ----------------------------------------------------------------------------- dataset and split
def split_cases(manifest: Iterable[dict[str, Any]]) -> dict[str, list[str]]:
    """Fixed dev/test split: per system, cases ordered by a salted hash of their name; the first 35% are dev."""
    by_system: dict[str, list[str]] = defaultdict(list)
    for row in manifest:
        by_system[row["system"]].append(row["name"])
    out: dict[str, list[str]] = {"dev": [], "test": []}
    for system in sorted(by_system):
        names = sorted(by_system[system], key=lambda n: hashlib.sha256((SPLIT_SALT + n).encode()).hexdigest())
        cut = round(DEV_FRACTION * len(names))
        out["dev"] += names[:cut]
        out["test"] += names[cut:]
    return out


def opaque_id(case_name: str) -> str:
    return "case-" + hashlib.sha256((SPLIT_SALT + case_name).encode()).hexdigest()[:12]


def download(names: list[str] | None, cache_dir: str | None = None) -> Path:
    from huggingface_hub import snapshot_download

    patterns = ["manifest.jsonl"] + [f"cases/{n}/*" for n in names or []]
    return Path(
        snapshot_download(
            DATASET, repo_type="dataset", revision=REVISION, allow_patterns=patterns, cache_dir=cache_dir
        )
    )


def read_manifest(root: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (root / "manifest.jsonl").read_text().splitlines() if line.strip()]


# ----------------------------------------------------------------------------- agent side: telemetry only
class AgentView:
    """Read access to the ten telemetry files of one case and to nothing else."""

    def __init__(self, case_dir: Path, case_id: str) -> None:
        self.case_id = case_id
        self._dir = case_dir

    def sql(self, file: str) -> str:
        if file not in AGENT_FILES:
            raise PermissionError(f"{file} is not visible to the agent")
        return f"read_parquet('{(self._dir / file).as_posix()}')"


@dataclass
class CaseTelemetry:
    case_id: str
    result: IngestResult
    window_start: datetime
    window_end: datetime


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SEVERITY = {"WARN": Severity.WARNING, "WARNING": Severity.WARNING, "ERROR": Severity.ERROR}
_SEVERITY |= {"SEVERE": Severity.ERROR, "FATAL": Severity.CRITICAL, "CRITICAL": Severity.CRITICAL}


def _ts(us: int) -> datetime:
    return _EPOCH + timedelta(microseconds=us)


def load_case(view: AgentView) -> CaseTelemetry:
    """Convert one case into Nexus' telemetry model.

    Spans are kept in full. Request, error and latency metrics are derived from server spans in 10-second buckets;
    availability, restarts, CPU and memory come from the Kubernetes metrics. Logs below WARNING are not loaded
    because the log agent never requests them.
    """
    import duckdb

    con = duckdb.connect()
    con.execute("set threads=1")
    result = IngestResult()
    bounds: dict[str, tuple[int, int]] = {}
    for window in ("normal", "abnormal"):
        rows = con.execute(
            f"""select epoch_us(time::timestamptz), trace_id, span_id, parent_span_id, service_name, span_name, duration,
                       "attr.span_kind", "attr.status_code", "attr.http.response.status_code"
                from {view.sql(f"{window}_traces.parquet")} order by time"""  # nosec B608
        ).fetchall()
        bounds[window] = (rows[0][0], rows[-1][0])
        for us, trace, span, parent, service, name, duration, kind, status, code in rows:
            if not service or service in LOAD_GENERATORS:
                continue
            start = _ts(us)
            attributes: dict[str, Any] = {"span.kind": (kind or "").lower()}
            if code is not None:
                attributes["http.response.status_code"] = int(code)
            result.spans.append(
                Span.model_construct(
                    trace_id=trace,
                    span_id=span,
                    parent_span_id=parent or None,
                    service=service,
                    name=name or "",
                    start=start,
                    end=start + timedelta(microseconds=(duration or 0) / 1000),
                    status=SpanStatus.ERROR if status == "Error" or (code or 0) >= 500 else SpanStatus.OK,
                    status_message=None,
                    peer_service=None,
                    attributes=attributes,
                )
            )
    start_us = bounds["abnormal"][0]
    end_us = bounds["abnormal"][1]
    result.metrics += _span_metrics(result.spans, bounds)
    result.metrics += _platform_metrics(con, view)
    result.events += _logs(con, view)
    con.close()
    return CaseTelemetry(view.case_id, result, _ts(start_us), _ts(end_us))


def _span_metrics(spans: list[Span], bounds: dict[str, tuple[int, int]]) -> list[MetricPoint]:
    first, last = bounds["normal"][0], bounds["abnormal"][1]
    size = BUCKET_S * 1_000_000
    buckets: dict[str, dict[int, list[tuple[float, bool]]]] = defaultdict(lambda: defaultdict(list))
    for s in spans:
        if s.attributes["span.kind"] != "server":
            continue
        us = int((s.start - _EPOCH) / timedelta(microseconds=1))
        buckets[s.service][(us - first) // size].append((s.duration_ms, s.status == SpanStatus.ERROR))
    out = []
    for service, by_bucket in buckets.items():
        for b in range((last - first) // size + 1):
            t = _ts(first + b * size)
            items = by_bucket.get(b, [])
            out.append(
                MetricPoint(name="request_rate", timestamp=t, value=len(items) / BUCKET_S, service=service)
            )
            if items:
                errors = sum(e for _, e in items) / len(items)
                p99 = float(np.percentile([d for d, _ in items], 99))
                out.append(MetricPoint(name="error_rate", timestamp=t, value=errors, service=service))
                out.append(MetricPoint(name="latency_p99_ms", timestamp=t, value=p99, service=service))
    return out


def _pod_service(pod: str, known: dict[str, str]) -> str:
    """Service of a pod: from pods whose metrics carry a service name, else the pod name without its suffixes."""
    if pod in known:
        return known[pod]
    parts = pod.split("-")
    if parts[-1].isdigit():  # statefulset replica
        return "-".join(parts[:-1])
    return "-".join(parts[:-2]) if len(parts) > 2 else pod


def _platform_metrics(con: Any, view: AgentView) -> list[MetricPoint]:
    wanted = {
        "k8s.container.ready",
        "k8s.container.restarts",
        "container.memory.working_set",
        "container.cpu.usage",
        "k8s.pod.cpu_limit_utilization",
    }
    names = ",".join(f"'{n}'" for n in sorted(wanted))
    union = " union all ".join(
        f"""select epoch_us(time::timestamptz) t, metric, value, service_name s, "attr.k8s.pod.name" pod
            from {view.sql(f"{w}_metrics.parquet")} where metric in ({names})"""  # nosec B608
        for w in ("normal", "abnormal")
    )
    rows = con.execute(f"select * from ({union}) order by t").fetchall()  # nosec B608
    known = {pod: s for _, m, _, s, pod in rows if pod and s and m == "container.cpu.usage"}
    limited = {
        _pod_service(pod, known) for _, m, _, _, pod in rows if pod and m == "k8s.pod.cpu_limit_utilization"
    }
    size = BUCKET_S * 1_000_000
    grouped: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    first_restarts: dict[str, float] = {}
    restarts: dict[str, dict[str, float]] = defaultdict(dict)
    for t, metric, value, _, pod in rows:
        if not pod or value is None:
            continue
        service = _pod_service(pod, known)
        if service in LOAD_GENERATORS:
            continue
        bucket = t // size
        if metric == "k8s.container.ready":
            grouped[("availability", service, bucket)].append(value)
        elif metric == "k8s.container.restarts":
            # Counter: report restarts since the first observation, summed over the service's pods.
            first_restarts.setdefault(pod, value)
            restarts[service][pod] = max(value - first_restarts[pod], 0.0)
            grouped[("restarts", service, bucket)] = [sum(restarts[service].values())]
        elif metric == "container.memory.working_set":
            grouped[("memory_bytes", service, bucket)].append(value)
        elif metric == "k8s.pod.cpu_limit_utilization" or service not in limited:
            grouped[("cpu_utilization", service, bucket)].append(value)
    return [
        MetricPoint(name=n, timestamp=_ts(b * size), value=sum(v) / len(v), service=s)
        for (n, s, b), v in grouped.items()
    ]


def _logs(con: Any, view: AgentView) -> list[CanonicalEvent]:
    levels = ",".join(f"'{lvl}'" for lvl in _SEVERITY)
    out = []
    for window in ("normal", "abnormal"):
        rows = con.execute(
            f"""select epoch_us(time::timestamptz), upper(level), service_name, message, trace_id, span_id
                from {view.sql(f"{window}_logs.parquet")} where upper(level) in ({levels})
                order by time limit 20000"""  # nosec B608
        ).fetchall()
        for i, (us, level, service, message, trace, span) in enumerate(rows):
            if service in LOAD_GENERATORS:
                continue
            out.append(
                CanonicalEvent(
                    event_id=f"{window[0]}{i}",
                    timestamp=_ts(us),
                    source=SOURCE,
                    service=service,
                    severity=_SEVERITY[level],
                    message=(message or "")[:2000],
                    trace_id=trace or None,
                    span_id=span or None,
                )
            )
    return out


# ----------------------------------------------------------------------------- answers in the benchmark's schema
@dataclass
class Answer:
    """One root cause plus the services its effect passes through, before conversion to the scorer's contract."""

    service: str | None
    fault_kind: str = "unknown"
    dependency: str | None = None
    edges: list[tuple[str, str]] = field(default_factory=list)
    finding: str | None = None
    explanation: str = ""
    also: list[str] = field(default_factory=list)  # other services that are down at the same time


def classify_fault_kind(category: str, evidence: list[dict[str, Any]]) -> str:
    """Translate a Nexus root-cause category and its evidence into the benchmark's fault vocabulary."""
    fixed = {
        "service_crash": "pod_failure",
        "memory_leak": "mem_stress",
        "cpu_saturation": "cpu_stress",
        "application_error": "jvm_method_exception",
        "unknown": "jvm_method_exception",
        "deployment_regression": "jvm_method_exception",
        "dependency_timeout": "jvm_method_latency",
    }
    if category != "network_fault":
        return fixed.get(category, "network_delay")
    findings = [e["data"] for e in evidence if e.get("data", {}).get("finding")]
    lost = [d for d in findings if d["finding"] == "unanswered"]
    worst = max(lost, key=lambda d: d["impact"]) if lost else None
    errors = [d for d in findings if d["finding"] == "caller_only_error"]
    if errors:
        d = max(errors, key=lambda d: d["impact"])
        if d.get("client_code") is None:
            return "http_aborted"  # the response never arrived
        if d.get("client_code") != d.get("server_code"):
            return "http_response_status_modified"
        return "http_payload_modified"  # the callee rejected a request that used to be valid
    slow = [d for d in findings if d["finding"] == "link_slow"]
    if worst and worst["p50_ms"] < STALL_MS and (worst["share"] >= 0.5 or not slow):
        return "http_aborted"  # refused immediately
    if slow:
        return _latency_kind(max(slow, key=lambda d: d["impact"]))
    return "network_partition"


def _latency_kind(d: dict[str, Any]) -> str:
    """Shape of the added delay: everything stalls, everything shifts, or only a retransmission tail."""
    if d["slow_p50_ms"] >= STALL_MS:
        return "network_partition"
    if d["p50_ms"] >= 0.2 * d["slow_p50_ms"]:  # the typical call is delayed, not only a tail
        constant = d["slow_p90_ms"] < 1.03 * d["slow_p10_ms"]
        # Proxies add a fixed delay per request; packet delays accumulate over round trips and vary.
        return "http_slow" if constant and not d.get("external_dependency") else "network_delay"
    return "network_loss"


def impact_edges(
    root: str, dependency: str | None, graph: ServiceGraph, degraded: set[str]
) -> list[tuple[str, str]]:
    """Fault-impact edges (cause -> affected caller) from the root towards the entry services."""
    edges = [(dependency, root)] if dependency and dependency != EXTERNAL else []
    seen, frontier = {root}, [root]
    while frontier:
        nxt = []
        for s in frontier:
            for caller in sorted(graph.up.get(s, ())):
                if caller in degraded and caller not in LOAD_GENERATORS:
                    edges.append((s, caller))
                    if caller not in seen:
                        seen.add(caller)
                        nxt.append(caller)
        frontier = nxt
    return list(dict.fromkeys(edges))


def to_contract(answer: Answer) -> dict[str, Any]:
    """The JSON contract of the official scorer. Every claim carries SQL that runs on the case's parquet files."""
    if not answer.service:
        return {"root_causes": [], "propagation": []}

    def quoted(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"

    svc = quoted(answer.service)
    if answer.fault_kind in ("pod_failure", "mem_stress", "cpu_stress"):
        metric = {
            "pod_failure": "('k8s.container.ready','k8s.container.restarts','k8s.deployment.available')",
            "mem_stress": "('container.memory.working_set')",
            "cpu_stress": "('container.cpu.usage')",
        }[answer.fault_kind]
        evidence = {
            "kind": "metric",
            "sql": "select metric, 'baseline' as win, min(value) lo, max(value) hi from normal_metrics "
            f'where metric in {metric} and (service_name = {svc} or "attr.k8s.pod.name" like {quoted(answer.service + "-%")}) '
            "group by metric union all select metric, 'incident', min(value), max(value) from abnormal_metrics "
            f'where metric in {metric} and (service_name = {svc} or "attr.k8s.pod.name" like {quoted(answer.service + "-%")}) group by metric',  # nosec B608
        }
    else:
        cols = (
            "span_name, count(*) n, quantile_cont(duration/1e6, 0.5) p50_ms, quantile_cont(duration/1e6, 0.95) p95_ms, "
            "avg((\"attr.status_code\"='Error')::int) error_rate"
        )
        evidence = {
            "kind": "trace",
            "sql": f"select 'baseline' as win, {cols} from normal_traces where service_name = {svc} group by span_name "
            f"union all select 'incident', {cols} from abnormal_traces where service_name = {svc} group by span_name "
            "order by span_name, win",  # nosec B608
        }
    evidence["claim"] = answer.explanation[:160] or f"{answer.service} deviates from its baseline"
    propagation = [
        {
            "from": a,
            "to": b,
            "evidence": [
                {
                    "kind": "trace",
                    "sql": "select count(*) calls, quantile_cont(duration/1e6, 0.95) p95_ms, "
                    "avg((\"attr.status_code\"='Error')::int) error_rate from abnormal_traces "
                    f"where service_name = {quoted(b)}",  # nosec B608
                    "claim": f"{b} depends on {a} and degrades",
                }
            ],
        }
        for a, b in answer.edges
    ]
    others = [to_contract(Answer(s, answer.fault_kind))["root_causes"][0] for s in answer.also]
    return {
        "root_causes": [
            {"service": answer.service, "fault_kind": answer.fault_kind, "evidence": [evidence]},
            *others,
        ],
        "propagation": propagation,
    }


# ----------------------------------------------------------------------------- approaches
@dataclass
class ServiceHealth:
    error_delta: float
    latency_ratio: float
    baseline_calls: int
    calls: int

    @property
    def degraded(self) -> bool:
        return self.error_delta >= 0.03 or self.latency_ratio >= 1.5


def service_health(case: CaseTelemetry) -> dict[str, ServiceHealth]:
    stats: dict[str, tuple[list[Span], list[Span]]] = defaultdict(lambda: ([], []))
    for s in case.result.spans:
        if s.attributes["span.kind"] in ("server", "consumer"):
            stats[s.service][s.start >= case.window_start].append(s)
    out = {}
    for service, (base, inc) in stats.items():
        if not base or not inc:
            continue

        def errors(spans: list[Span]) -> float:
            return sum(s.status == SpanStatus.ERROR for s in spans) / len(spans)

        p95 = [float(np.percentile([s.duration_ms for s in spans], 95)) for spans in (base, inc)]
        out[service] = ServiceHealth(
            errors(inc) - errors(base), p95[1] / max(p95[0], 0.1), len(base), len(inc)
        )
    return out


def observed_graph(case: CaseTelemetry) -> ServiceGraph:
    owner = {(s.trace_id, s.span_id): s.service for s in case.result.spans}
    edges = {
        (owner.get((s.trace_id, s.parent_span_id or ""), s.service), s.service) for s in case.result.spans
    }
    return ServiceGraph(edges)


def run_baseline(case: CaseTelemetry) -> Answer:
    """Blame the loudest service: the largest error-rate increase, or without errors the largest p95 increase.

    Fault kinds are the most common one on the development split for each case (errors: a failed pod, latency:
    network delay).
    """
    health = service_health(case)
    if not health:
        return Answer(None)
    by_error = max(health, key=lambda s: (health[s].error_delta, s))
    if health[by_error].error_delta >= 0.05:
        root, kind = by_error, "pod_failure"
    else:
        root, kind = max(health, key=lambda s: (health[s].latency_ratio, s)), "network_delay"
    degraded = {s for s, h in health.items() if h.degraded}
    edges = impact_edges(root, None, observed_graph(case), degraded)
    return Answer(root, kind, edges=edges, explanation=f"{root} shows the largest increase")


async def run_nexus(case: CaseTelemetry, call_path_analysis: bool) -> tuple[Answer, dict[str, Any]]:
    from nexus.application.engine import InvestigationEngine
    from nexus.config import Settings
    from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
    from nexus.knowledge.seed import seed_knowledge
    from nexus.providers.registry import ModelRegistry

    settings = Settings(
        _env_file=None,
        investigation_model="",
        classification_model="",
        call_path_analysis=call_path_analysis,
        max_trace_spans=1_000_000 if call_path_analysis else 4000,
    )
    store = MemoryTelemetryStore()
    await store.write_spans(TENANT, case.result.spans)
    await store.write_metrics(TENANT, case.result.metrics)
    await store.write_events(TENANT, case.result.events)
    models = ModelRegistry(settings)
    kb = KnowledgeBase(MemoryKnowledgeStore(), models.embedder)
    await seed_knowledge(kb, TENANT)
    engine = InvestigationEngine(settings, TelemetryGateway(store, store, store, store), kb, models)
    incident = IncidentContext(
        incident_id=case.case_id,
        tenant_id=TENANT,
        title="Elevated error rate / latency on customer-facing services",
        description="Alert fired by monitoring; root cause unknown.",
        reported_at=case.window_end,
        window_start=case.window_start,
        window_end=case.window_end,
        domain_hint=Domain.RELIABILITY,
    )
    rt = engine.runtime(TENANT, "benchmark", "admin", case.case_id)
    out = await engine.start(incident, rt, case.case_id)
    report = out.get("report") or {}
    evidence = out.get("evidence") or {}
    hyps = [h for h in report.get("hypotheses", []) if h["status"] != "rejected"]
    trail = {
        "errors": out.get("errors") or [],
        "tool_calls": rt.tool_ctx.budget.calls,
        "ranked": [[h["category"], h["component"], h["support_score"], h["confidence"]] for h in hyps[:5]],
    }
    top = report.get("top_hypothesis")
    if not top:
        return Answer(None), trail
    cited = [evidence[e] for e in top["supporting_evidence"] if e in evidence]
    findings = [e for e in cited if e["signal"] == "trace" and e["data"].get("finding")]
    trail["evidence"] = [e["summary"][:200] for e in cited[:4]]
    links = [e["data"].get("dependency") for e in findings if e["service"] == top["component"]]
    dependency = next((d for d in links if d), None) if top["category"] == "network_fault" else None
    health = service_health(case)
    degraded = {s for s, h in health.items() if h.degraded}
    kind = classify_fault_kind(top["category"], [e for e in cited if e["service"] == top["component"]])
    return (
        Answer(
            top["component"],
            kind,
            dependency,
            impact_edges(top["component"], dependency, observed_graph(case), degraded),
            findings[0]["data"]["finding"] if findings else None,
            cited[0]["summary"] if cited else top["description"],
            also=[
                h["component"]
                for h in hyps
                if top["category"] == h["category"] == "service_crash"
                and h["component"] != top["component"]
                and h["confidence"] == "high"
                and h["support_score"] >= 0.8 * top["support_score"]
            ],
        ),
        trail,
    )


# ----------------------------------------------------------------------------- scoring side
def required_injection(label: dict[str, Any], injection: dict[str, Any]) -> dict[str, Any]:
    """The injection record reduced to the faults an agent must name (``role: required``), per the dataset card."""
    engine = injection.get("engine_config")
    if not (isinstance(engine, list) and engine and isinstance(engine[0], dict)):
        return injection  # single-fault legacy record
    required = [f["index"] for f in label["faults"] if f["role"] == "required"]
    return {**injection, "engine_config": [engine[i] for i in required]}


def apply_label_rules(answer: dict[str, Any], label: dict[str, Any]) -> dict[str, Any]:
    """Two rules the scorer package predates: optional faults are not penalised, ``also_accept`` names count."""
    norm = lambda s: s.lower().replace("-", "").replace("_", "")  # noqa: E731
    required = {norm(f["service"]) for f in label["faults"] if f["role"] == "required"}
    optional = {norm(f["service"]) for f in label["faults"] if f["role"] == "optional"} - required
    aliases = {
        norm(a): f["service"]
        for f in label["faults"]
        if f["role"] == "required"
        for a in f.get("also_accept") or []
    }
    causes = []
    for rc in answer["root_causes"]:
        name = norm(rc["service"])
        if name in optional and name not in aliases:
            continue
        causes.append(
            {**rc, "service": aliases.get(name, rc["service"]) if name not in required else rc["service"]}
        )
    return {**answer, "root_causes": causes}


SCORE_KEYS = (
    "exact_match",
    "f1",
    "precision",
    "recall",
    "any_service_hit",
    "path_reachability",
    "node_f1",
    "edge_f1",
    "sql_executable_rate",
)


def score(case_dir: Path, answer: dict[str, Any]) -> dict[str, Any]:
    from rcabench_platform.v3.sdk.evaluation.causal_graph import CausalGraph
    from rcabench_platform.v3.sdk.evaluation.v2 import evaluate_v2

    label = json.loads((case_dir / "label.json").read_text())
    injection = json.loads((case_dir / "injection.json").read_text())
    graph = (
        CausalGraph.model_validate(json.loads((case_dir / "causal_graph.json").read_text()))
        if label.get("process_applicable")
        else None
    )
    official = asyncio.run(
        evaluate_v2(apply_label_rules(answer, label), required_injection(label, injection), case_dir, graph)
    )
    unadjusted = asyncio.run(evaluate_v2(answer, injection, case_dir, graph))
    out: dict[str, Any] = {k: getattr(official, k) for k in SCORE_KEYS}
    if graph is None:
        out["node_f1"] = out["edge_f1"] = out["path_reachability"] = None
    if answer["root_causes"]:
        out["parse_error"] = official.parse_error if label else None
    out["unadjusted_exact_match"] = unadjusted.exact_match
    out["unadjusted_f1"] = unadjusted.f1
    out["label_mismatch"] = _truth_differs(label, official)
    out["truth"] = [[m.gt_service, m.gt_fault_kind.value, m.status.value] for m in official.per_fault]
    return out


def _truth_differs(label: dict[str, Any], official: Any) -> bool:
    """True if the scorer's ground truth is not what ``label.json`` requires (would invalidate the case)."""
    from rcabench_platform.v3.sdk.evaluation.v2 import map_chaos_type

    want = Counter(
        (f["service"], map_chaos_type(f["chaos_type"]).value)
        for f in label["faults"]
        if f["role"] == "required"
    )
    got = Counter((m.gt_service, m.gt_fault_kind.value) for m in official.per_fault)
    return bool(got) and want != got


# ----------------------------------------------------------------------------- runner
def run_case(args: tuple[str, str, str, tuple[str, ...]]) -> list[dict[str, Any]]:
    root, name, system, approaches = args
    logging.disable(logging.WARNING)
    case_dir = Path(root) / "cases" / name
    out = []
    t0 = time.perf_counter()
    case = load_case(AgentView(case_dir, opaque_id(name)))
    load_s = time.perf_counter() - t0
    for approach in approaches:
        t0 = time.perf_counter()
        trail: dict[str, Any] = {}
        try:
            if approach == "baseline":
                answer = run_baseline(case)
            else:
                answer, trail = asyncio.run(run_nexus(case, approach == "nexus"))
            error = None
        except Exception as exc:
            answer, error = Answer(None), f"{type(exc).__name__}: {exc}"[:300]
        seconds = time.perf_counter() - t0
        contract = to_contract(answer)
        out.append(
            {
                "case": name,
                "system": system,
                "approach": approach,
                "answer": [answer.service, answer.fault_kind, *answer.also] if answer.service else None,
                "edges": answer.edges,
                "seconds": round(seconds, 2),
                "load_seconds": round(load_s, 2),
                "error": error,
                **score(case_dir, contract),
                "trail": trail,
            }
        )
    return out


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def mean(key: str) -> float | None:
        values = [float(r[key]) for r in rows if r.get(key) is not None]
        return round(statistics.mean(values), 4) if values else None

    n = len(rows)
    lo, hi = wilson(sum(bool(r["exact_match"]) for r in rows), n)
    return {
        "cases": n,
        **{k: mean(k) for k in (*SCORE_KEYS, "unadjusted_exact_match", "unadjusted_f1")},
        "exact_match_ci95": [round(lo, 4), round(hi, 4)],
        "median_seconds": round(statistics.median(r["seconds"] for r in rows), 2) if rows else None,
        "failed_runs": sum(r["error"] is not None for r in rows),
        "label_mismatches": sum(r["label_mismatch"] for r in rows),
    }


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return centre - half, centre + half


def run(
    split: str,
    limit: int | None = None,
    approaches: tuple[str, ...] = APPROACHES,
    workers: int = 2,
    cache_dir: str | None = None,
) -> dict[str, Any]:
    manifest = read_manifest(download(None, cache_dir))
    systems = {r["name"]: r["system"] for r in manifest}
    names = split_cases(manifest)[split]
    if limit:  # spread over systems instead of taking the first system only
        names = names[:: max(1, len(names) // limit)][:limit]
    root = download(names, cache_dir)
    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    jobs = [(str(root), n, systems[n], approaches) for n in names]
    with ProcessPoolExecutor(workers) as pool:
        for i, part in enumerate(pool.map(run_case, jobs), start=1):
            rows += part
            if i % 20 == 0:
                logging.getLogger(__name__).info("%d/%d cases", i, len(names))
    summary = {a: summarize([r for r in rows if r["approach"] == a]) for a in approaches}
    per_system = {
        s: {a: summarize([r for r in rows if r["approach"] == a and r["system"] == s]) for a in approaches}
        for s in sorted(set(systems[n] for n in names))
    }
    kinds: dict[str, dict[str, Any]] = {}
    for a in approaches:
        table: dict[str, Counter[str]] = defaultdict(Counter)
        for r in rows:
            if r["approach"] == a:
                for _, kind, status in r["truth"]:
                    table[kind][status] += 1
        kinds[a] = {k: dict(v) for k, v in sorted(table.items(), key=lambda kv: -sum(kv[1].values()))}
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "dataset": DATASET,
        "revision": REVISION,
        "scorer": "rcabench-platform " + _version("rcabench-platform"),
        "split": split,
        "cases": len(names),
        "duration_s": round(time.perf_counter() - started, 1),
        "summary": summary,
        "per_system": per_system,
        "per_fault_kind": kinds,
        "results": rows,
    }


def _version(package: str) -> str:
    from importlib.metadata import version

    return version(package)


def render_summary(report: dict[str, Any]) -> str:
    approaches = list(report["summary"])
    keys = [
        "cases",
        *SCORE_KEYS,
        "unadjusted_exact_match",
        "exact_match_ci95",
        "median_seconds",
        "failed_runs",
        "label_mismatches",
    ]
    lines = [
        f"OpenRCA 2.0 {report['split']} split: {report['cases']} cases, {report['scorer']}",
        "",
        "| metric | " + " | ".join(approaches) + " |",
        "|---|" + "---|" * len(approaches),
    ]
    lines += [
        f"| {k} | " + " | ".join(str(report["summary"][a].get(k)) for a in approaches) + " |" for k in keys
    ]
    return "\n".join(lines) + "\n"


def write_results(report: dict[str, Any], out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"openrca2_{report['split']}.json"
    path.write_text(json.dumps(report, indent=1, default=str) + "\n")
    return path
