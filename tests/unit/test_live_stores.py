"""Live adapters against recorded API shapes (the live-backends workflow runs them against real containers)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from nexus.domain.ports import LogQuery
from nexus.domain.telemetry import Severity, SpanStatus
from nexus.infrastructure.telemetry.live_stores import (
    OpenSearchLogStore,
    PrometheusMetricStore,
    TempoTraceStore,
    opensearch_hit_to_event,
    otel_severity,
)

T0 = datetime(2026, 11, 30, 8, 0, tzinfo=UTC)

# Shape written by the OTel Collector opensearch exporter (SS4O), as observed in the live-backends workflow.
SS4O_HIT = {
    "_index": "nexus-logs-otel",
    "_id": "K1ObK6IBsrzSEHXgnVCi",
    "_source": {
        "attributes": {
            "data_stream": {"dataset": "default"},
            "service": "checkout",
            "source": "opentelemetry",
        },
        "body": "payment gateway timeout after 400ms",
        "resource": {"deployment.environment": "ci-live", "service.name": "checkout"},
        "severity": {"text": "ERROR", "number": 17},
        "@timestamp": "2026-11-30T08:39:08.320761338Z",
        "traceId": "d846149b692cbf1d4a80141a4e4ba554",
    },
}
CANONICAL_HIT = {
    "_index": "nexus-logs-network",
    "_id": "1",
    "_source": {
        "@timestamp": "2026-11-30T08:00:00Z",
        "service": "product-catalog",
        "host": "node-1",
        "severity_num": 30,
        "source": "suricata",
        "message": "ET SCAN Nmap",
        "src_ip": "10.0.0.5",
    },
}


def _client(handler: Any, base: str = "http://backend") -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=base, transport=httpx.MockTransport(handler))


def test_hits_parse_both_document_shapes():
    otel = opensearch_hit_to_event(SS4O_HIT)
    assert (otel.service, otel.severity, otel.source, otel.environment) == (
        "checkout",
        Severity.ERROR,
        "opentelemetry",
        "ci-live",
    )
    assert (
        otel.message.startswith("payment gateway timeout") and otel.trace_id == SS4O_HIT["_source"]["traceId"]
    )
    assert "data_stream" not in otel.attributes and otel.attributes["service"] == "checkout"
    canon = opensearch_hit_to_event(CANONICAL_HIT)
    assert (canon.service, canon.host, canon.severity, canon.src_ip) == (
        "product-catalog",
        "node-1",
        Severity.WARNING,
        "10.0.0.5",
    )
    # Zeek conn record as shipped by Fluent Bit: literal dotted keys, source added by the modify filter
    zeek = opensearch_hit_to_event(
        {
            "_source": {
                "@timestamp": "2026-11-30T08:00:00Z",
                "source": "zeek",
                "id.orig_h": "10.77.1.2",
                "id.resp_h": "10.0.0.9",
                "uid": "C1",
            }
        }
    )
    assert (zeek.source, zeek.src_ip, zeek.dst_ip) == ("zeek", "10.77.1.2", "10.0.0.9")
    suricata = opensearch_hit_to_event(
        {
            "_source": {
                "@timestamp": "2026-11-30T08:00:00Z",
                "source": "suricata",
                "src_ip": "10.78.1.2",
                "dest_ip": "10.0.0.9",
                "alert": {"signature": "ET SCAN Potential SSH Scan"},
            }
        }
    )
    assert suricata.dst_ip == "10.0.0.9" and suricata.message == "ET SCAN Potential SSH Scan"
    no_text = {"_source": {"@timestamp": "2026-11-30T08:00:00Z", "severity": {"number": 21}, "body": "x"}}
    assert opensearch_hit_to_event(no_text).severity == Severity.CRITICAL
    assert [otel_severity(n) for n in (1, 5, 9, 13, 17, 24)] == list(Severity)


async def test_opensearch_query_matches_any_schema_and_never_uses_query_string():
    seen: dict[str, Any] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["path"] = req.url.path
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"hits": {"hits": [SS4O_HIT, CANONICAL_HIT]}})

    store = OpenSearchLogStore("http://os", "nexus-logs-*", client=_client(handler))
    q = LogQuery(
        tenant_id="t",
        start=T0,
        end=T0 + timedelta(hours=1),
        services=["product-catalog"],
        min_severity=Severity.ERROR,
        text='timeout" OR *:*',
    )
    events = await store.search_logs(q)
    assert seen["path"] == "/nexus-logs-*/_search" and len(events) == 2
    body = json.dumps(seen["body"])
    assert "query_string" not in body
    svc = seen["body"]["query"]["bool"]["filter"][1]["bool"]["should"]
    fields = {next(iter(c["terms"])) for c in svc}
    assert {"service.keyword", "attributes.service.keyword", "resource.service.name.keyword"} <= fields
    sev = seen["body"]["query"]["bool"]["filter"][2]["bool"]["should"]
    assert {"range": {"severity_num": {"gte": 40}}} in sev and {
        "range": {"severity.number": {"gte": 17}}
    } in sev
    mm = seen["body"]["query"]["bool"]["must"][0]["multi_match"]
    assert mm["fields"] == ["message", "body", "alert.signature"] and mm["query"] == 'timeout" OR *:*'


async def test_opensearch_pages_with_search_after_beyond_the_result_window():
    bodies: list[dict[str, Any]] = []

    def hit(i: int) -> dict[str, Any]:
        src = {**CANONICAL_HIT["_source"], "message": f"line {i}"}
        return {**CANONICAL_HIT, "_id": str(i), "_source": src, "sort": [i, i]}

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        bodies.append(body)
        if body["size"] > 10_000:
            return httpx.Response(400, json={"error": "Result window is too large"})
        start = body.get("search_after", [-1])[0] + 1
        n = min(body["size"], 12_500 - start)
        return httpx.Response(200, json={"hits": {"hits": [hit(i) for i in range(start, start + n)]}})

    store = OpenSearchLogStore("http://os", "nexus-logs-*", client=_client(handler))
    q = LogQuery(tenant_id="t", start=T0, end=T0 + timedelta(hours=1), limit=20_000)
    events = await store.search_logs(q)
    assert len(events) == 12_500 and events[-1].message == "line 12499"
    assert [b["size"] for b in bodies] == [10_000, 10_000] and bodies[1]["search_after"] == [9_999, 9_999]
    # a limit inside one page stops after one request
    bodies.clear()
    assert len(await store.search_logs(q.model_copy(update={"limit": 50}))) == 50 and len(bodies) == 1

    def failing(req: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "bad mapping"})

    with pytest.raises(httpx.HTTPStatusError, match="bad mapping"):
        await OpenSearchLogStore("http://os", "x", client=_client(failing)).search_logs(q)


async def test_prometheus_parses_series_skips_nan_and_rejects_unsafe_labels():
    seen: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["query"] = req.url.params["query"]
        values = [[T0.timestamp(), "0.5"], [T0.timestamp() + 15, "NaN"], [T0.timestamp() + 30, "1.5"]]
        return httpx.Response(
            200, json={"data": {"result": [{"metric": {"service_name": "checkout"}, "values": values}]}}
        )

    store = PrometheusMetricStore("http://prom", client=_client(handler))
    pts = await store.query_metric("t", "request_rate", T0, T0 + timedelta(minutes=5), "checkout")
    assert [p.value for p in pts] == [0.5, 1.5] and pts[0].timestamp == T0
    assert 'service_name="checkout"' in seen["query"]
    assert await store.query_metric("t", "unknown_metric", T0, T0, "checkout") == []
    with pytest.raises(ValueError):
        await store.query_metric("t", "request_rate", T0, T0, 'x"} or vector(1) #')


def _b64(hexid: str) -> str:
    return base64.b64encode(bytes.fromhex(hexid)).decode()


async def test_tempo_normalises_ids_and_searches_with_traceql():
    tid, root, child = "d846149b692cbf1d4a80141a4e4ba554", "aa" * 8, "bb" * 8
    ns = int(T0.timestamp() * 1e9)

    def span(sid: str, parent: str | None, code: int) -> dict[str, Any]:
        s: dict[str, Any] = {
            "traceId": _b64(tid),
            "spanId": _b64(sid),
            "name": "op",
            "startTimeUnixNano": str(ns),
            "endTimeUnixNano": str(ns + 5_000_000),
            "status": {"code": code},
        }
        if parent:
            s["parentSpanId"] = _b64(parent)
        return s

    trace = {
        "batches": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
                "scopeSpans": [{"spans": [span(root, None, 2)]}],
            },
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "payment"}}]},
                "scopeSpans": [{"spans": [span(child, root, 1)]}],
            },
        ]
    }
    seen: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/search":
            seen["q"] = req.url.params["q"]
            return httpx.Response(200, json={"traces": [{"traceID": tid}]})
        if req.url.path == f"/api/traces/{tid}":
            return httpx.Response(200, json=trace)
        return httpx.Response(404)

    store = TempoTraceStore("http://tempo", client=_client(handler))
    spans = await store.get_trace("t", tid)
    assert {s.trace_id for s in spans} == {tid}
    pay = next(s for s in spans if s.service == "payment")
    assert pay.parent_span_id == root and pay.status == SpanStatus.OK
    found = await store.find_spans("t", T0, T0 + timedelta(hours=1), service="checkout", errors_only=True)
    assert seen["q"] == '{ resource.service.name = "checkout" && status = error }'
    # only the spans matching the predicates, not every span of the matching traces
    assert [(s.service, s.status) for s in found] == [("checkout", SpanStatus.ERROR)]
    assert len(await store.find_spans("t", T0, T0 + timedelta(hours=1))) == 2
    assert await store.get_trace("t", "0" * 32) == []
    with pytest.raises(ValueError):
        await store.get_trace("t", "not-hex")
