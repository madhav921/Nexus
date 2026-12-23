from datetime import UTC, datetime, timedelta

import pytest

from nexus.domain.telemetry import CanonicalEvent, EventType
from nexus.evaluation import iot23
from nexus.intelligence.network_analysis import analyze_repeated_connections, analyze_scans

T0 = datetime(2026, 1, 1, tzinfo=UTC)
DEVICE = "192.168.1.10"


def conn(i: float, dst: str, port: int, state: str = "S0", proto: str = "tcp", sent: int = 0, got: int = 0):
    return CanonicalEvent(
        timestamp=T0 + timedelta(seconds=i),
        source="zeek",
        event_type=EventType.NETWORK_CONNECTION,
        src_ip=DEVICE,
        dst_ip=dst,
        dst_port=port,
        attributes={"conn_state": state, "proto": proto, "orig_bytes": str(sent), "resp_bytes": str(got)},
    )


def kinds(events):
    return [f.kind for f in analyze_repeated_connections(events)]


def test_repeated_unanswered_calls_are_beaconing():
    assert kinds([conn(i * 8, "8.8.4.4", 6667) for i in range(6)]) == ["c2_beaconing"]


def test_same_small_exchange_is_beaconing_except_on_web_ports():
    keepalive = [conn(i * 15, "8.8.4.4", 4554, "SF", sent=11, got=11) for i in range(6)]
    assert kinds(keepalive) == ["c2_beaconing"]
    assert kinds([conn(i * 15, "8.8.4.4", 443, "SF", sent=11, got=11) for i in range(6)]) == []


@pytest.mark.parametrize("port,proto", [(123, "udp"), (53, "udp"), (5000, "udp")])
def test_time_dns_and_udp_retries_are_not_beaconing(port, proto):
    assert kinds([conn(i * 8, "8.8.4.4", port, proto=proto) for i in range(20)]) == []


def test_retries_to_an_internal_host_are_not_beaconing():
    assert kinds([conn(i * 8, "192.168.1.1", 8000) for i in range(20)]) == []


def test_mass_of_empty_connections_is_a_flood():
    assert kinds([conn(i / 100, "8.8.4.4", 80) for i in range(300)]) == ["traffic_flood"]


def test_busy_but_real_traffic_is_not_a_flood():
    assert kinds([conn(i / 10, "8.8.4.4", 443, "SF", sent=900, got=5000) for i in range(300)]) == []


def test_scan_needs_one_port_over_many_hosts():
    sweep = [conn(i, f"8.8.{i}.1", 23) for i in range(20)]
    peers = [conn(i, f"8.8.{i}.1", 20000 + i, proto="udp") for i in range(20)]
    time_pool = [conn(i, f"8.8.{i}.1", 123, proto="udp") for i in range(20)]
    assert [f.kind for f in analyze_scans(sweep)] == ["port_scan"]
    assert analyze_scans(peers) == [] and analyze_scans(time_pool) == []


# ------------------------------------------------------------------------------------------------ evaluator
FIELDS = (
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\t"
    "resp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\t"
    "resp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label"
)
ROW = "15258798{i:02d}.0\tC{i}\t192.168.1.10\t5\t8.8.4.4\t23\ttcp\t-\t-\t-\t-\tS0\t-\t-\t0\tS\t1\t60\t0\t0\t"


def test_labels_never_reach_the_parser():
    lines = [
        "#separator \\x09",
        "#path\tconn",
        FIELDS,
        ROW.format(i=10) + "-   Malicious   C&C",  # v2 separates labels with spaces ...
        "broken\tline",
        ROW.format(i=11) + "(empty)\tMalicious\tPartOfAHorizontalPortScan",  # ... or with tabs
        ROW.format(i=12) + "-   benign   -",
    ]
    events, labels, quarantined = iot23.parse(lines)
    assert labels == ["C&C", "PartOfAHorizontalPortScan", ""] and quarantined == 1
    for e in events:
        text = e.model_dump_json().lower()
        assert "malicious" not in text and "benign" not in text and "portscan" not in text


def test_split_keeps_families_apart_and_skips_the_mislabelled_capture():
    dev, test = iot23.captures("dev"), iot23.captures("test")
    assert not {c.group for c in dev} & {c.group for c in test}
    assert len(dev) + len(test) == 27
    assert "CTU-Honeypot-Capture-7-1" not in {c.name for c in dev + test}


def test_scoring_counts_device_windows():
    cap = iot23.Capture("x", "mirai", True)
    events = [conn(i * 8, "8.8.4.4", 6667) for i in range(6)] + [conn(900, "8.8.4.4", 6667)]
    units = iot23.score_capture(cap, events, ["C&C"] * 7)
    r = iot23.summarize(units)["nexus"]
    assert (r["tp"], r["fn"]) == (1, 1)
    assert r["attack_type_named"] == {"c2_beaconing": {"windows": 2, "named": 1}}
