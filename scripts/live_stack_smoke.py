"""Live-stack smoke test: OTLP -> OTel Collector -> OpenSearch / Prometheus / Tempo -> Nexus read adapters.

Run against the compose observability stack with its ports published on localhost (see
``infrastructure/ci/docker-compose.live.yml``)::

    docker compose -f docker-compose.yml -f infrastructure/ci/docker-compose.live.yml \
        up -d otel-collector opensearch prometheus tempo loki
    python scripts/live_stack_smoke.py

It emits synthetic-but-real OTLP traces and logs for a two-service call (checkout-api -> payment, with injected
errors), waits for the backends to index them, then reads them back exclusively through Nexus' adapters
(``OpenSearchLogStore``, ``PrometheusMetricStore``, ``TempoTraceStore``). Exit code 0 only if every check passes.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import Severity, SpanStatus
from nexus.infrastructure.telemetry.live_stores import (
    OpenSearchLogStore,
    PrometheusMetricStore,
    TempoTraceStore,
)

COLLECTOR = os.environ.get("NEXUS_LIVE_COLLECTOR_URL", "http://localhost:4318")
OPENSEARCH = os.environ.get("NEXUS_LIVE_OPENSEARCH_URL", "http://localhost:9200")
PROMETHEUS = os.environ.get("NEXUS_LIVE_PROMETHEUS_URL", "http://localhost:9090")
TEMPO = os.environ.get("NEXUS_LIVE_TEMPO_URL", "http://localhost:3200")
EMIT_SECONDS = int(os.environ.get("NEXUS_LIVE_EMIT_SECONDS", "90"))
# Optional: the host directory Fluent Bit tails (compose mounts ./datasets/network), and Grafana.
NETWORK_DIR = os.environ.get("NEXUS_LIVE_NETWORK_DIR")
GRAFANA = os.environ.get("NEXUS_LIVE_GRAFANA_URL")
GRAFANA_PASSWORD = os.environ.get("GRAFANA_ADMIN_PASSWORD", "")
RUN_ID = secrets.token_hex(4)


def _attr(key: str, value: str | int) -> dict[str, Any]:
    v = {"intValue": str(value)} if isinstance(value, int) else {"stringValue": value}
    return {"key": key, "value": v}


def _resource(service: str) -> dict[str, Any]:
    return {"attributes": [_attr("service.name", service), _attr("deployment.environment", "ci-live")]}


def make_trace(error: bool) -> tuple[str, dict[str, Any]]:
    trace_id = secrets.token_hex(16)
    root, child = secrets.token_hex(8), secrets.token_hex(8)
    now = time.time_ns()
    code = 2 if error else 1

    def span(sid: str, parent: str | None, name: str, start: int, dur_ms: int, kind: int) -> dict[str, Any]:
        s: dict[str, Any] = {
            "traceId": trace_id,
            "spanId": sid,
            "name": name,
            "kind": kind,
            "startTimeUnixNano": str(start),
            "endTimeUnixNano": str(start + dur_ms * 1_000_000),
            "attributes": [_attr("http.method", "POST"), _attr("nexus.run", RUN_ID)],
            "status": {"code": code, **({"message": "payment gateway timeout"} if error else {})},
        }
        if parent:
            s["parentSpanId"] = parent
        return s

    payload = {
        "resourceSpans": [
            {
                "resource": _resource("checkout-api"),
                "scopeSpans": [{"spans": [span(root, None, "POST /checkout", now, 420 if error else 40, 2)]}],
            },
            {
                "resource": _resource("payment"),
                "scopeSpans": [
                    {"spans": [span(child, root, "POST /charge", now + 2_000_000, 400 if error else 20, 2)]}
                ],
            },
        ]
    }
    return trace_id, payload


def make_logs(trace_id: str, error: bool) -> dict[str, Any]:
    now = str(time.time_ns())
    msg = (
        f"payment gateway timeout after 400ms run={RUN_ID}"
        if error
        else f"order placed successfully run={RUN_ID}"
    )
    return {
        "resourceLogs": [
            {
                "resource": _resource("checkout-api"),
                "scopeLogs": [
                    {
                        "logRecords": [
                            {
                                "timeUnixNano": now,
                                "observedTimeUnixNano": now,
                                "severityNumber": 17 if error else 9,
                                "severityText": "ERROR" if error else "INFO",
                                "body": {"stringValue": msg},
                                "traceId": trace_id,
                                "attributes": [_attr("nexus.run", RUN_ID)],
                            }
                        ]
                    }
                ],
            }
        ]
    }


def emit(client: httpx.Client) -> list[str]:
    """Send a trace + log every ~2s for EMIT_SECONDS (1 in 3 erroring) so rate() windows have samples."""
    error_traces: list[str] = []
    deadline = time.monotonic() + EMIT_SECONDS
    i = 0
    while time.monotonic() < deadline:
        error = i % 3 == 0
        trace_id, traces = make_trace(error)
        client.post(f"{COLLECTOR}/v1/traces", json=traces).raise_for_status()
        client.post(f"{COLLECTOR}/v1/logs", json=make_logs(trace_id, error)).raise_for_status()
        if error:
            error_traces.append(trace_id)
        i += 1
        time.sleep(2)
    print(f"emitted {i} traces/logs ({len(error_traces)} with errors), run={RUN_ID}")
    return error_traces


async def wait_for(label: str, fn: Any, timeout: float = 120.0) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            last = await fn()
            if last:
                return last
        except Exception as exc:
            last = exc
        await asyncio.sleep(5)
    print(f"[{label}] gave up waiting; last result: {last!r}")
    return last if not isinstance(last, Exception) else None


def write_network_logs(directory: Path) -> tuple[str, str]:
    """Append one Zeek conn record and one Suricata alert (lab-style, synthetic) to the files Fluent Bit tails."""
    zeek_ip = f"10.77.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    suri_ip = f"10.78.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}"
    conn = {
        "ts": round(time.time(), 3),
        "uid": f"C{RUN_ID}",
        "id.orig_h": zeek_ip,
        "id.orig_p": 51515,
        "id.resp_h": "10.0.0.9",
        "id.resp_p": 22,
        "proto": "tcp",
        "conn_state": "S0",
    }
    alert = {
        "timestamp": datetime.now(UTC).isoformat(),
        "event_type": "alert",
        "src_ip": suri_ip,
        "dest_ip": "10.0.0.9",
        "dest_port": 22,
        "proto": "TCP",
        "alert": {"signature": f"ET SCAN Potential SSH Scan run={RUN_ID}", "severity": 2},
    }
    with (directory / "zeek" / "conn.log").open("a") as f:
        f.write(json.dumps(conn) + "\n")
    with (directory / "suricata" / "eve.json").open("a") as f:
        f.write(json.dumps(alert) + "\n")
    return zeek_ip, suri_ip


async def check_grafana(results: dict[str, bool]) -> None:
    assert GRAFANA
    async with httpx.AsyncClient(base_url=GRAFANA, auth=("admin", GRAFANA_PASSWORD), timeout=15) as g:
        health = (await g.get("/api/health")).json()
        sources = {d["uid"] for d in (await g.get("/api/datasources")).json()}
        prom = await g.get("/api/datasources/uid/prometheus/health")
        dash = (await g.get("/api/search", params={"type": "dash-db"})).json()
    print(f"grafana: db={health.get('database')} datasources={sorted(sources)} prometheus={prom.status_code}")
    print(f"grafana: dashboards={[d.get('title') for d in dash]}")
    results["grafana.datasources_provisioned"] = {"prometheus", "tempo", "loki"} <= sources
    results["grafana.prometheus_datasource_healthy"] = prom.status_code == 200
    results["grafana.dashboard_provisioned"] = bool(dash)


def dump_opensearch_sample(client: httpx.Client) -> None:
    """Print one indexed document and the index mapping (diagnostics for schema drift)."""
    try:
        r = client.get(f"{OPENSEARCH}/nexus-logs-*/_search", params={"size": 1})
        print("opensearch sample:", json.dumps(r.json().get("hits", {}).get("hits", [])[:1])[:2000])
    except httpx.HTTPError as exc:
        print("opensearch sample unavailable:", exc)


async def main() -> int:
    start = datetime.now(UTC) - timedelta(minutes=1)
    network_ips = write_network_logs(Path(NETWORK_DIR)) if NETWORK_DIR else None
    with httpx.Client(timeout=15) as client:
        error_traces = emit(client)
        dump_opensearch_sample(client)
    end = datetime.now(UTC) + timedelta(minutes=1)
    results: dict[str, bool] = {}

    logs = OpenSearchLogStore(OPENSEARCH, "nexus-logs-*")
    metrics = PrometheusMetricStore(PROMETHEUS, step_seconds=15)
    traces = TempoTraceStore(TEMPO)
    try:
        q = LogQuery(
            tenant_id="ci", start=start, end=end, services=["checkout-api"], text=f"timeout run={RUN_ID}"
        )
        events = await wait_for("opensearch", lambda: logs.search_logs(q)) or []
        print(
            f"opensearch: {len(events)} matching events; first={events[0].model_dump_json() if events else None}"
        )
        results["opensearch.search_by_service_and_text"] = bool(events) and all(
            e.service == "checkout-api" and "timeout" in e.message for e in events
        )
        results["opensearch.severity_and_trace_parsed"] = bool(events) and all(
            e.severity == Severity.ERROR and e.trace_id in error_traces for e in events
        )
        q_err = q.model_copy(update={"text": f"run={RUN_ID}", "min_severity": Severity.ERROR})
        sev_events = await logs.search_logs(q_err)
        results["opensearch.min_severity_filter"] = bool(sev_events) and all(
            e.severity is not None and e.severity >= Severity.ERROR for e in sev_events
        )

        rate = await wait_for(
            "prometheus", lambda: metrics.query_metric("ci", "request_rate", start, end, "checkout-api")
        )
        err = await metrics.query_metric("ci", "error_rate", start, end, "checkout-api")
        p99 = await metrics.query_metric("ci", "latency_p99_ms", start, end, "checkout-api")
        print(
            f"prometheus: request_rate={len(rate or [])} pts (max {max((p.value for p in rate or []), default=0):.3f}),"
            f" error_rate max={max((p.value for p in err), default=0):.3f}, p99 max={max((p.value for p in p99), default=0):.1f}"
        )
        results["prometheus.request_rate"] = bool(rate) and max(p.value for p in rate) > 0
        results["prometheus.error_rate"] = bool(err) and 0 < max(p.value for p in err) <= 1
        results["prometheus.latency_p99_ms"] = bool(p99) and max(p.value for p in p99) > 0

        tid = error_traces[0]
        spans = await wait_for("tempo.get_trace", lambda: traces.get_trace("ci", tid)) or []
        print(f"tempo: trace {tid} -> {[(s.service, s.name, s.status.value) for s in spans]}")
        results["tempo.get_trace"] = {s.service for s in spans} == {"checkout-api", "payment"} and all(
            s.trace_id == tid for s in spans
        )
        results["tempo.parent_child"] = any(s.parent_span_id for s in spans if s.service == "payment")
        found = (
            await wait_for(
                "tempo.find_spans",
                lambda: traces.find_spans("ci", start, end, service="checkout-api", errors_only=True),
            )
            or []
        )
        print(f"tempo: find_spans(errors_only) -> {len(found)} spans")
        results["tempo.find_spans_errors"] = bool(found) and any(s.status == SpanStatus.ERROR for s in found)

        if network_ips:
            zeek_ip, suri_ip = network_ips
            nq = LogQuery(tenant_id="ci", start=start, end=end, sources=["zeek", "suricata"])

            async def network_events() -> list[Any]:
                got = await logs.search_logs(nq)
                ips = {e.src_ip for e in got}
                return got if {zeek_ip, suri_ip} <= ips else []

            net = await wait_for("fluent-bit", network_events) or []
            mine = [e for e in net if e.src_ip in (zeek_ip, suri_ip)]
            print(f"fluent-bit -> opensearch: {[(e.source, e.src_ip, e.dst_ip, e.message) for e in mine]}")
            results["fluentbit.zeek_conn_indexed"] = any(
                e.source == "zeek" and e.src_ip == zeek_ip and e.dst_ip == "10.0.0.9" for e in mine
            )
            results["fluentbit.suricata_alert_indexed"] = any(
                e.source == "suricata" and e.src_ip == suri_ip and RUN_ID in e.message for e in mine
            )
        if GRAFANA:
            await check_grafana(results)
    finally:
        for c in (logs.client, metrics.client, traces.client):
            await c.aclose()

    for name, ok in results.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
