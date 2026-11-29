from __future__ import annotations

import json

from nexus.domain.telemetry import EventType, Severity
from nexus.ingestion.base import parse_timestamp
from nexus.ingestion.changes import ChangeEventSource, PrometheusExportSource
from nexus.ingestion.generic import GenericLogSource
from nexus.ingestion.loghub import LogHubSource
from nexus.ingestion.network import CICIDS2017Source, SuricataSource, ZeekSource, community_id
from nexus.ingestion.opentelemetry import OpenTelemetrySource
from nexus.ingestion.registry import get_source


def test_timestamp_formats():
    assert parse_timestamp("2026-11-01T10:00:00Z").isoformat() == "2026-11-01T10:00:00+00:00"
    assert parse_timestamp("2026-11-01 10:00:00,123").microsecond == 123000
    assert parse_timestamp("2026-11-01T15:30:00+05:30").hour == 10
    assert parse_timestamp(1767225600).year == 2026
    assert parse_timestamp(1767225600123).year == 2026  # millis
    assert parse_timestamp("10.0.0.1 - - [01/Nov/2026:10:00:00 +0000] GET /").day == 1
    assert parse_timestamp("no time here") is None


def test_generic_json_and_text_with_quarantine_and_stacktrace():
    lines = [
        json.dumps(
            {
                "timestamp": "2026-11-01T10:00:00Z",
                "level": "error",
                "message": "db down",
                "service": "api",
                "trace_id": "abc",
                "user": "x",
                "exception": "Traceback...",
            }
        ),
        "2026-11-01 10:00:01 ERROR Failed to connect: ConnectionRefusedError",
        "  at com.example.Foo(Foo.java:1)",
        "{not json",
        "garbage without a timestamp",
    ]
    r = GenericLogSource().parse_lines(lines, service="fallback")
    assert len(r.events) == 2 and len(r.quarantined) == 2
    e0, e1 = r.events
    assert (e0.service, e0.severity, e0.trace_id, e0.event_type) == (
        "api",
        Severity.ERROR,
        "abc",
        EventType.EXCEPTION,
    )
    assert e1.service == "fallback" and "at com.example" in e1.message
    assert e1.message.startswith("Failed to connect")  # timestamp/level prefix stripped
    assert e0.host is None  # missing fields stay null


def test_loghub_formats_and_labels():
    hdfs = [
        "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_38865049064139660 terminating"
    ]
    r = LogHubSource().parse_lines(hdfs, dataset="HDFS", labels={"blk_38865049064139660": True})
    e = r.events[0]
    assert (
        e.request_id == "blk_38865049064139660"
        and e.anomaly_label is True
        and e.provenance.dataset == "LogHub/HDFS"
    )
    bgl = [
        "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO instruction cache parity error corrected",
        "KERNDTLB 1118536327 2005.06.11 R30-M0-N9-C:J16-U01 2005-06-11-17.32.07.581048 R30-M0-N9-C:J16-U01 RAS KERNEL FATAL data TLB error interrupt",
    ]
    r = LogHubSource().parse_lines(bgl, dataset="BGL")
    assert [e.anomaly_label for e in r.events] == [False, True] and r.events[1].severity == Severity.CRITICAL
    spark = [
        "17/06/09 20:10:40 INFO executor.CoarseGrainedExecutorBackend: Registered signal handlers for [TERM, HUP, INT]"
    ]
    assert (
        LogHubSource().parse_lines(spark, dataset="Spark").events[0].service == "CoarseGrainedExecutorBackend"
    )
    zk = [
        "2015-07-29 17:41:44,747 - INFO  [QuorumPeer[myid=1]/0:0:0:0:0:0:0:0:2181:FastLeaderElection@774] - Notification time out: 3200"
    ]
    assert LogHubSource().parse_lines(zk, dataset="Zookeeper").events[0].service == "FastLeaderElection"
    assert LogHubSource().parse_lines(["bad line"], dataset="HDFS").quarantined


def test_community_id_reference_vector():
    # Reference value from the Community ID spec test suite (TCP 128.232.110.120:34855 -> 66.35.250.204:80)
    assert (
        community_id("128.232.110.120", "66.35.250.204", 34855, 80, "tcp") == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    )
    # direction independent
    assert community_id("66.35.250.204", "128.232.110.120", 80, 34855, 6) == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    assert community_id("1.1.1.1", "2.2.2.2", None, 80, "tcp") is None


def test_zeek_json_and_tsv():
    j = [
        json.dumps(
            {
                "_path": "dns",
                "ts": 1767225600.5,
                "uid": "C1",
                "id.orig_h": "10.0.0.5",
                "id.orig_p": 5353,
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 53,
                "proto": "udp",
                "query": "x.example.com",
                "qtype_name": "TXT",
                "rcode_name": "NOERROR",
            }
        )
    ]
    e = ZeekSource().parse_lines(j).events[0]
    assert e.event_type == EventType.DNS and e.attributes["query"] == "x.example.com" and e.community_id
    tsv = [
        "#separator \\x09",
        "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state",
        "1767225600.0\tC2\t10.0.0.5\t40000\t10.0.0.9\t445\ttcp\t-\tREJ",
    ]
    e = ZeekSource().parse_lines(tsv).events[0]
    assert e.dst_port == 445 and e.attributes["conn_state"] == "REJ" and "service" not in e.attributes


def test_suricata_alert_and_dns():
    lines = [
        json.dumps(
            {
                "timestamp": "2026-11-01T10:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "203.0.113.5",
                "src_port": 4444,
                "dest_ip": "10.0.0.10",
                "dest_port": 8080,
                "proto": "TCP",
                "flow_id": 1,
                "community_id": "1:abc",
                "alert": {
                    "signature": "ET EXPLOIT test",
                    "signature_id": 1,
                    "severity": 1,
                    "category": "Attempted Admin",
                },
            }
        ),
        json.dumps(
            {
                "timestamp": "2026-11-01T10:00:01Z",
                "event_type": "dns",
                "src_ip": "10.0.0.3",
                "dest_ip": "10.0.0.2",
                "proto": "UDP",
                "dns": {"type": "query", "rrname": "a.b.c", "rrtype": "A"},
            }
        ),
    ]
    a, d = SuricataSource().parse_lines(lines).events
    assert (
        a.event_type == EventType.IDS_ALERT and a.severity == Severity.CRITICAL and a.community_id == "1:abc"
    )
    assert d.attributes["query"] == "a.b.c"


def test_cicids_csv():
    rows = [
        "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Label",
        "x,192.168.10.5,1234,192.168.10.50,80,6,3/7/2017 8:55,100,DDoS",
        "y,192.168.10.5,1235,192.168.10.50,80,6,03/07/2017 08:56:01,100,BENIGN",
    ]
    r = CICIDS2017Source().parse_lines(rows)
    assert [e.anomaly_label for e in r.events] == [True, False]
    assert r.events[0].provenance.dataset == "CIC-IDS2017"


def test_otlp_logs_traces_metrics():
    payload = {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cart"}}]},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "0af7651916cd43dd8448eb211c80319c",
                                "spanId": "b7ad6b7169203331",
                                "name": "GET",
                                "startTimeUnixNano": "1767225600000000000",
                                "endTimeUnixNano": "1767225600100000000",
                                "status": {"code": 2, "message": "boom"},
                            }
                        ]
                    }
                ],
            }
        ],
        "resourceMetrics": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cart"}}]},
                "scopeMetrics": [
                    {
                        "metrics": [
                            {
                                "name": "error_rate",
                                "gauge": {
                                    "dataPoints": [{"timeUnixNano": "1767225600000000000", "asDouble": 0.5}]
                                },
                            }
                        ]
                    }
                ],
            }
        ],
    }
    r = OpenTelemetrySource().parse_payload(payload)
    assert r.spans[0].status.value == "error" and r.spans[0].duration_ms == 100
    assert r.events[0].trace_id == "0af7651916cd43dd8448eb211c80319c"
    assert r.metrics[0].value == 0.5 and r.metrics[0].service == "cart"


def test_changes_and_prometheus_export():
    c = ChangeEventSource().parse_lines(
        [
            json.dumps(
                {
                    "timestamp": "2026-11-01T10:00:00Z",
                    "kind": "deployment",
                    "service": "api",
                    "description": "v2",
                    "version": "2",
                }
            ),
            "{}",
        ]
    )
    assert len(c.changes) == 1 and len(c.quarantined) == 1
    p = PrometheusExportSource().parse_lines(
        [
            json.dumps(
                {
                    "data": {
                        "result": [
                            {
                                "metric": {"__name__": "up", "job": "api"},
                                "values": [[1767225600, "1"], [1767225630, "0"]],
                            }
                        ]
                    }
                }
            )
        ]
    )
    assert [m.value for m in p.metrics] == [1.0, 0.0] and p.metrics[0].service == "api"


def test_registry_disable(monkeypatch):
    monkeypatch.setenv("NEXUS_DISABLED_SOURCES", "zeek")
    import pytest

    with pytest.raises(KeyError):
        get_source("zeek")
    assert get_source("suricata").name == "suricata"


def test_kafka_message_parsing():
    import pytest

    from nexus.ingestion.kafka_consumer import parse_message

    tenant, r = parse_message(
        {"tenant_id": "t", "source": "generic", "lines": ["2026-11-01T10:00:00Z ERROR boom"]}
    )
    assert tenant == "t" and len(r.events) == 1
    with pytest.raises(ValueError):
        parse_message({"source": "generic", "lines": []})
