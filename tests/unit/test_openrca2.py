"""OpenRCA 2.0 adapter: isolation of the answer key, the frozen split, and an end-to-end run on a made-up case."""

from __future__ import annotations

import asyncio
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from nexus.evaluation import openrca2 as o
from nexus.intelligence.call_analysis import analyze_calls

duckdb = pytest.importorskip("duckdb")
T0 = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
ANSWER_FILES = ("env.json", "injection.json", "label.json", "causal_graph.json")


def _write_case(root: Path, delay_ms: float) -> Path:
    """frontend -> search -> geo; the search -> geo path gains a jittered delay in the incident window."""
    case = root / "search-geo-delay-secret"
    case.mkdir()
    con = duckdb.connect()
    rng = random.Random(7)
    for w, window in enumerate(("normal", "abnormal")):
        rows = []
        for i in range(120):
            t = T0 + timedelta(seconds=300 * w + 2.4 * i)
            extra = delay_ms * rng.uniform(0.8, 1.6) if w else 0.0
            tid = f"{w}{i:030x}"
            for sid, parent, svc, name, kind, off, ms in (
                ("a", None, "frontend", "HTTP /hotels", "Server", 0, 12 + extra),
                ("b", "a", "frontend", "Search/Nearby", "Client", 1, 10 + extra),
                ("c", "b", "search", "Search/Nearby", "Server", 1.5, 9 + extra),
                ("d", "c", "search", "Geo/Nearby", "Client", 2, 3 + extra + rng.random()),
                ("e", "d", "geo", "Geo/Nearby", "Server", 2.5 + extra / 2, 2),
            ):
                start = t + timedelta(milliseconds=off)
                rows.append((start, tid, sid, parent, svc, name, int(ms * 1e6), kind, "Unset", None))
        con.execute(
            """create or replace table t(time timestamptz_ns, trace_id varchar, span_id varchar, parent_span_id varchar,
            service_name varchar, span_name varchar, duration ubigint, "attr.span_kind" varchar,
            "attr.status_code" varchar, "attr.http.response.status_code" usmallint)"""
        )
        con.executemany("insert into t values (?,?,?,?,?,?,?,?,?,?)", rows)
        con.execute(f"copy t to '{case / f'{window}_traces.parquet'}' (format parquet)")
        con.execute(
            """create or replace table m(time timestamptz, metric varchar, value double, service_name varchar,
            "attr.k8s.pod.name" varchar)"""
        )
        for i in range(30):
            for svc in ("frontend", "search", "geo"):
                t = T0 + timedelta(seconds=300 * w + 10 * i)
                pod = f"{svc}-5d9dc7d8c5-5k757"
                con.execute("insert into m values (?,?,?,?,?)", (t, "container.cpu.usage", 0.1, svc, pod))
                con.execute("insert into m values (?,?,?,?,?)", (t, "k8s.container.ready", 1.0, "ksm", pod))
        for s in ("metrics", "metrics_sum", "metrics_histogram"):
            con.execute(f"copy m to '{case / f'{window}_{s}.parquet'}' (format parquet)")
        con.execute(
            """create or replace table l(time timestamptz, level varchar, service_name varchar, message varchar,
            trace_id varchar, span_id varchar)"""
        )
        con.execute(f"copy l to '{case / f'{window}_logs.parquet'}' (format parquet)")
    for name in ANSWER_FILES:
        (case / name).write_text(json.dumps({"answer": "search"}))
    return case


def test_agent_view_exposes_only_the_ten_telemetry_files(tmp_path: Path) -> None:
    view = o.AgentView(tmp_path, "case-1")
    assert len(o.AGENT_FILES) == 10
    for name in (*ANSWER_FILES, "manifest.jsonl", "../other/label.json", "conclusion.parquet"):
        with pytest.raises(PermissionError):
            view.sql(name)


def test_investigation_does_not_depend_on_the_answer_files_or_case_name(tmp_path: Path) -> None:
    case_dir = _write_case(tmp_path, 1500)
    case_id = o.opaque_id(case_dir.name)
    assert "search" not in case_id
    first = o.load_case(o.AgentView(case_dir, case_id))
    answer, _ = asyncio.run(o.run_nexus(first, True))
    for name in ANSWER_FILES:
        (case_dir / name).unlink()
    second = o.load_case(o.AgentView(case_dir.rename(tmp_path / "renamed"), case_id))
    again, _ = asyncio.run(o.run_nexus(second, True))
    assert answer == again
    assert (answer.service, answer.fault_kind, answer.dependency) == ("search", "network_delay", "geo")
    assert ("geo", "search") in answer.edges and ("search", "frontend") in answer.edges
    text = " ".join(e.message for e in first.result.events) + str(first.case_id)
    assert "secret" not in text


def test_call_analysis_is_silent_when_nothing_changed(tmp_path: Path) -> None:
    case = o.load_case(o.AgentView(_write_case(tmp_path, 0), "case-1"))
    spans = case.result.spans
    base = [s for s in spans if s.start < case.window_start]
    assert analyze_calls([s for s in spans if s.start >= case.window_start], base) == []


def test_split_is_frozen_and_disjoint() -> None:
    manifest = [{"name": f"c{i}", "system": "ts" if i % 3 else "hs"} for i in range(100)]
    split = o.split_cases(manifest)
    assert split == o.split_cases(reversed(manifest))
    assert not set(split["dev"]) & set(split["test"])
    assert len(split["dev"]) + len(split["test"]) == 100
    assert (o.SPLIT_SALT, o.DEV_FRACTION) == ("nexus-openrca2-v1:", 0.35)


def test_label_rules_follow_the_dataset_card() -> None:
    label = {
        "faults": [
            {"index": 0, "service": "cart", "role": "required", "also_accept": ["checkout"]},
            {"index": 1, "service": "ad", "role": "optional"},
            {"index": 2, "service": "email", "role": "not_effective"},
        ]
    }
    injection = {"engine_config": [{"app": "cart"}, {"app": "ad"}, {"app": "email"}]}
    assert o.required_injection(label, injection)["engine_config"] == [{"app": "cart"}]
    causes = [{"service": s, "fault_kind": "http_slow"} for s in ("checkout", "ad", "email")]
    kept = o.apply_label_rules({"root_causes": causes, "propagation": []}, label)["root_causes"]
    assert [c["service"] for c in kept] == ["cart", "email"]
