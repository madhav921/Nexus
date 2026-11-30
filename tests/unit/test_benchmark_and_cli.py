from __future__ import annotations

from pathlib import Path

from nexus.cli import main
from nexus.config import Settings
from nexus.evaluation.benchmark import run_benchmark, write_report
from nexus.simulation.generator import Simulator
from nexus.simulation.scenarios import CATALOG, CONTROL_CATALOG, HARD_CATALOG, get_scenario


def test_catalog_size_and_determinism():
    assert len(CATALOG) >= 50 and len(HARD_CATALOG) >= 10 and len(CONTROL_CATALOG) >= 5
    kinds = {s.expected_category for s in CATALOG}
    assert {
        "db_connection_exhaustion",
        "deployment_regression",
        "service_crash",
        "memory_leak",
        "cache_failure",
        "queue_consumer_lag",
        "suspicious_dns",
        "ids_alert",
        "port_scan",
    } <= kinds
    a = Simulator(get_scenario("memory_leak")).generate()
    b = Simulator(get_scenario("memory_leak")).generate()
    assert a.counts == b.counts and a.metrics[100].value == b.metrics[100].value


async def test_benchmark_produces_metrics_and_reports(tmp_path: Path):
    ids = [
        "db_connection_exhaustion__product-catalog__0",
        "suspicious_dns__10_0_1_14__0",
        "control__healthy__0",
    ]
    report = await run_benchmark(Settings(_env_file=None), scenario_ids=ids)
    nexus = report["summary"]["nexus"]
    assert nexus["scenarios"] == 2 and nexus["controls"] == 1
    for key in (
        "root_cause_recall_at_3",
        "mrr",
        "evidence_precision",
        "false_positive_rate",
        "latency_p50_s",
    ):
        assert key in nexus
    assert report["summary"]["direct_log"]["false_positive_rate"] == 1.0  # baselines never abstain
    j, m = write_report(report, tmp_path)
    assert j.exists() and "| root_cause_top1 |" in m.read_text()


def test_cli_analyze_on_sample_log(capsys):
    sample = Path(__file__).resolve().parents[2] / "examples" / "orders-service.log"
    assert main(["analyze", str(sample), "--service", "orders"]) == 0
    out = capsys.readouterr().out
    assert "db_connection_exhaustion @ orders" in out and "Caveats" in out


def test_cli_demo_non_interactive(capsys):
    assert main(["demo", "--scenario", "cache_failure", "--approve", "0"]) == 0
    out = capsys.readouterr().out
    assert "cache_failure @ valkey-cart" in out and "recovered" in out


def test_dashboard_downsample_buckets():
    from datetime import UTC, datetime, timedelta

    from nexus.application.observability_service import downsample
    from nexus.domain.telemetry import MetricPoint

    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    pts = [MetricPoint(name="m", timestamp=t0 + timedelta(seconds=i), value=float(i)) for i in range(100)]
    out = downsample(pts, t0, t0 + timedelta(seconds=100), 10)
    assert len(out) == 10 and out[0][1] == 4.5 and out[-1][1] == 94.5
    assert downsample([], t0, t0 + timedelta(seconds=1), 10) == []
