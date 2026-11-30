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


def dump_opensearch_sample(client: httpx.Client) -> None:
    """Print one indexed document and the index mapping (diagnostics for schema drift)."""
    try:
        r = client.get(f"{OPENSEARCH}/nexus-logs-*/_search", params={"size": 1})
        print("opensearch sample:", json.dumps(r.json().get("hits", {}).get("hits", [])[:1])[:2000])
    except httpx.HTTPError as exc:
        print("opensearch sample unavailable:", exc)


async def main() -> int:
    start = datetime.now(UTC) - timedelta(minutes=1)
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
    finally:
        for c in (logs.client, metrics.client, traces.client):
            await c.aclose()

    for name, ok in results.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
