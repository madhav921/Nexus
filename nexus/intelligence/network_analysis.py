"""Deterministic network/security analytics over Zeek & Suricata events.

Findings are labelled as *confirmed IDS alerts* (signature matched by Suricata/Zeek notice) or
*heuristic indicators* (statistical patterns that may be benign). IP reputation is never assumed.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from nexus.domain.telemetry import CanonicalEvent, EventType

ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}
FAILED_CONN_STATES = {"S0", "REJ", "RSTO", "RSTR", "RSTOS0", "SH", "OTH"}
INFRA_PORTS = {
    53,
    123,
    5353,
}  # DNS, NTP, mDNS: retried by every healthy device, so never scored as scans/beacons
WEB_PORTS = {80, 443, 8080, 8443}
SMALL_EXCHANGE_BYTES = 1000


def is_internal(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def is_routable(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def registered_domain(name: str) -> str:
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


@dataclass
class NetworkFinding:
    kind: str  # suspicious_dns | port_scan | brute_force_auth | ids_alert | lateral_movement | c2_beaconing | traffic_flood
    confirmed: bool
    summary: str
    src: str | None
    dst: str | None
    score: float
    event_ids: list[str] = field(default_factory=list)
    data: dict[str, object] = field(default_factory=dict)
    first_seen: object = None


def analyze_dns(
    events: list[CanonicalEvent], min_queries: int = 30, entropy_th: float = 3.5
) -> list[NetworkFinding]:
    per_domain: dict[tuple[str | None, str], list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if e.event_type != EventType.DNS:
            continue
        q = str(e.attributes.get("query") or "")
        if q:
            per_domain[(e.src_ip, registered_domain(q))].append(e)
    findings = []
    for (src, domain), evs in per_domain.items():
        subs = [str(e.attributes.get("query", "")).rstrip(".")[: -len(domain)].rstrip(".") for e in evs]
        subs = [s for s in subs if s]
        if not subs:
            continue
        unique = len(set(subs))
        avg_len = sum(len(s) for s in subs) / len(subs)
        ent = sum(shannon_entropy(s) for s in subs) / len(subs)
        nx = sum(1 for e in evs if str(e.attributes.get("rcode", "")).upper() == "NXDOMAIN")
        txt = sum(1 for e in evs if str(e.attributes.get("qtype", "")).upper() == "TXT")
        if len(evs) >= min_queries and unique / len(evs) > 0.8 and (ent >= entropy_th or avg_len > 30):
            score = round(min(len(evs) / 100, 3) + ent / 2 + (txt / len(evs)), 2)
            findings.append(
                NetworkFinding(
                    kind="suspicious_dns",
                    confirmed=False,
                    summary=(
                        f"{src} issued {len(evs)} queries to {unique} unique high-entropy subdomains of {domain} "
                        f"(avg entropy {ent:.2f}, avg label length {avg_len:.0f}, {nx} NXDOMAIN, {txt} TXT) — "
                        "consistent with DNS tunnelling/exfiltration or DGA; not confirmed"
                    ),
                    src=src,
                    dst=domain,
                    score=score,
                    event_ids=[e.event_id for e in evs[:20]],
                    data={
                        "queries": len(evs),
                        "unique_subdomains": unique,
                        "avg_entropy": round(ent, 2),
                        "avg_length": round(avg_len, 1),
                        "nxdomain": nx,
                        "txt": txt,
                    },
                    first_seen=min(e.timestamp for e in evs),
                )
            )
    return findings


def analyze_scans(
    events: list[CanonicalEvent], min_ports: int = 25, min_hosts: int = 15
) -> list[NetworkFinding]:
    """A source that mostly fails to connect while sweeping one port over many hosts, or many ports of one host.

    Counting hosts per port keeps peer-to-peer traffic (many hosts, all on different ports) out, and DNS/NTP are
    skipped because a device whose resolver or time servers are unreachable retries a whole pool of them.
    """
    hosts_by_port: dict[str, dict[int | None, set[str | None]]] = defaultdict(lambda: defaultdict(set))
    ports_by_host: dict[str, dict[str | None, set[int | None]]] = defaultdict(lambda: defaultdict(set))
    failed: Counter[str] = Counter()
    evs_by_src: dict[str, list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if e.event_type != EventType.NETWORK_CONNECTION or not e.src_ip or e.dst_port in INFRA_PORTS:
            continue
        hosts_by_port[e.src_ip][e.dst_port].add(e.dst_ip)
        ports_by_host[e.src_ip][e.dst_ip].add(e.dst_port)
        evs_by_src[e.src_ip].append(e)
        if str(e.attributes.get("conn_state", "")) in FAILED_CONN_STATES:
            failed[e.src_ip] += 1
    out = []
    for src, evs in evs_by_src.items():
        sweep_port, swept = max(hosts_by_port[src].items(), key=lambda kv: len(kv[1]))
        most_ports = max(len(p) for p in ports_by_host[src].values())
        dst_ports = len(hosts_by_port[src])
        dst_hosts = len(ports_by_host[src])
        n = len(evs)
        fail_ratio = failed[src] / n
        if (most_ports < min_ports and len(swept) < min_hosts) or fail_ratio < 0.5:
            continue
        shape = (
            f"port {sweep_port} on {len(swept)} hosts"
            if len(swept) >= min_hosts
            else "many ports of one host"
        )
        out.append(
            NetworkFinding(
                kind="port_scan",
                confirmed=False,
                summary=(
                    f"{src} contacted {dst_ports} distinct ports on {dst_hosts} hosts ({shape}); "
                    f"{fail_ratio:.0%} of {n} connections failed/rejected — scan-like behaviour"
                ),
                src=src,
                dst=None,
                score=round(min(max(most_ports, len(swept)) / 50, 3) + fail_ratio, 2),
                event_ids=[e.event_id for e in evs[:20]],
                data={
                    "distinct_ports": dst_ports,
                    "distinct_hosts": dst_hosts,
                    "failed_ratio": round(fail_ratio, 2),
                },
                first_seen=min(e.timestamp for e in evs),
            )
        )
    return out


def _payload(e: CanonicalEvent) -> tuple[int, int]:
    def num(v: object) -> int:
        try:
            return int(str(v))
        except ValueError:
            return 0

    return num(e.attributes.get("orig_bytes")), num(e.attributes.get("resp_bytes"))


def analyze_repeated_connections(
    events: list[CanonicalEvent], min_beacons: int = 4, flood_connections: int = 100
) -> list[NetworkFinding]:
    """One source opening connection after connection to the same endpoint without exchanging real data.

    - ``traffic_flood``: at least ``flood_connections`` of them in the window, nearly all empty.
    - ``c2_beaconing``: a handful, to an external TCP endpoint, that go unanswered (malware retrying a dead control
      server) or, on ports other than web ports, answer with the same few bytes each time (a keep-alive).
    """
    groups: dict[tuple[str, str, int], list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if (
            e.event_type == EventType.NETWORK_CONNECTION
            and e.src_ip
            and e.dst_ip
            and e.dst_port
            and e.dst_port not in INFRA_PORTS
        ):
            groups[(e.src_ip, e.dst_ip, e.dst_port)].append(e)
    out = []
    for (src, dst, port), evs in groups.items():
        if len(evs) < min_beacons:
            continue
        empty = [e for e in evs if sum(_payload(e)) == 0 and e.attributes.get("conn_state") != "SF"]
        span = (max(e.timestamp for e in evs) - min(e.timestamp for e in evs)).total_seconds()
        kind = ""
        if len(evs) >= flood_connections and len(empty) / len(evs) >= 0.9:
            kind = "traffic_flood"
            text = (
                f"{src} opened {len(evs)} connections to {dst}:{port} in {span:.0f}s, "
                f"{len(empty) / len(evs):.0%} of them empty — consistent with a flood (DoS) from this host"
            )
            score = 2.5 + min(len(evs) / 1000, 2)
        elif is_routable(dst) and str(evs[0].attributes.get("proto")).lower() == "tcp":
            sizes = Counter(_payload(e) for e in evs if 0 < sum(_payload(e)) <= SMALL_EXCHANGE_BYTES)
            same = sizes.most_common(1)[0][1] if sizes else 0
            if len(empty) >= min_beacons:
                kind, text = "c2_beaconing", f"{len(empty)} of {len(evs)} connections unanswered or empty"
            elif same >= min_beacons and port not in WEB_PORTS:
                kind, text = "c2_beaconing", f"{same} of {len(evs)} connections exchanged the same few bytes"
            text = f"{src} keeps calling {dst}:{port}: {text if kind else ''} — consistent with C2 beaconing"
            score = 1.5 + min(len(evs) / 20, 1.5)
        if kind:
            out.append(
                NetworkFinding(
                    kind=kind,
                    confirmed=False,
                    summary=text + " (heuristic)",
                    src=src,
                    dst=dst,
                    score=round(score, 2),
                    event_ids=[e.event_id for e in evs[:20]],
                    data={
                        "connections": len(evs),
                        "empty": len(empty),
                        "port": port,
                        "span_s": round(span, 1),
                    },
                    first_seen=min(e.timestamp for e in evs),
                )
            )
    return out


def analyze_auth(events: list[CanonicalEvent], min_failures: int = 15) -> list[NetworkFinding]:
    """Brute force: many failed logins from one source (HTTP 401/403 on auth paths, auth events, SSH notices)."""
    fails: dict[tuple[str | None, str | None], list[CanonicalEvent]] = defaultdict(list)
    success: dict[tuple[str | None, str | None], list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        status = e.attributes.get("status_code")
        uri = str(e.attributes.get("uri") or "")
        is_auth = e.event_type == EventType.AUTH or any(
            k in uri.lower() for k in ("login", "auth", "signin", "token")
        )
        if not is_auth:
            continue
        key = (e.src_ip, e.dst_ip)
        outcome = str(e.attributes.get("outcome", "")).lower()
        if status in (401, 403) or outcome == "failure":
            fails[key].append(e)
        elif (isinstance(status, int) and 200 <= status < 300) or outcome == "success":
            success[key].append(e)
    out = []
    for key, evs in fails.items():
        if len(evs) < min_failures:
            continue
        later_success = [s for s in success.get(key, []) if s.timestamp >= evs[0].timestamp]
        out.append(
            NetworkFinding(
                kind="brute_force_auth",
                confirmed=False,
                summary=(
                    f"{key[0]} made {len(evs)} failed authentication attempts against {key[1]}"
                    + (
                        f", followed by {len(later_success)} successful login(s) — possible credential compromise"
                        if later_success
                        else ""
                    )
                ),
                src=key[0],
                dst=key[1],
                score=round(min(len(evs) / 30, 3) + (1.5 if later_success else 0), 2),
                event_ids=[e.event_id for e in (evs[:15] + later_success[:5])],
                data={"failures": len(evs), "successes_after": len(later_success)},
                first_seen=evs[0].timestamp,
            )
        )
    return out


def analyze_alerts(events: list[CanonicalEvent]) -> list[NetworkFinding]:
    groups: dict[tuple[str, str | None], list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if e.event_type == EventType.IDS_ALERT or (e.event_type == EventType.NOTICE and e.source == "zeek"):
            sig = str(e.attributes.get("signature") or e.attributes.get("note") or e.message)
            groups[(sig, e.src_ip)].append(e)
    out = []
    for (sig, src), evs in groups.items():
        dsts = Counter(e.dst_ip for e in evs)
        cids = {e.community_id for e in evs if e.community_id}
        cat = evs[0].attributes.get("category")
        out.append(
            NetworkFinding(
                kind="ids_alert",
                confirmed=True,
                summary=f"{len(evs)}x IDS alert '{sig}'{f' ({cat})' if cat else ''} from {src} to {', '.join(str(d) for d, _ in dsts.most_common(3))}",
                src=src,
                dst=dsts.most_common(1)[0][0],
                score=round(1.5 + min(len(evs) / 10, 2), 2),
                event_ids=[e.event_id for e in evs[:20]],
                data={
                    "signature": sig,
                    "count": len(evs),
                    "category": cat,
                    "community_ids": sorted(cids)[:10],
                },
                first_seen=min(e.timestamp for e in evs),
            )
        )
    return out


def analyze_lateral(events: list[CanonicalEvent], min_targets: int = 5) -> list[NetworkFinding]:
    targets: dict[str, set[str]] = defaultdict(set)
    evs_by: dict[str, list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if (
            e.event_type == EventType.NETWORK_CONNECTION
            and e.dst_port in ADMIN_PORTS
            and is_internal(e.src_ip)
            and is_internal(e.dst_ip)
            and e.src_ip
            and e.dst_ip
        ):
            if str(e.attributes.get("conn_state", "SF")) in FAILED_CONN_STATES:
                continue
            targets[e.src_ip].add(e.dst_ip)
            evs_by[e.src_ip].append(e)
    return [
        NetworkFinding(
            kind="lateral_movement",
            confirmed=False,
            summary=(
                f"internal host {src} established admin-protocol sessions (SMB/RDP/SSH/WinRM) to "
                f"{len(dsts)} internal hosts — possible lateral movement indicator"
            ),
            src=src,
            dst=None,
            score=round(min(len(dsts) / 5, 3), 2),
            event_ids=[e.event_id for e in evs_by[src][:20]],
            data={
                "targets": sorted(dsts)[:20],
                "ports": sorted({e.dst_port for e in evs_by[src] if e.dst_port}),
            },
            first_seen=min(e.timestamp for e in evs_by[src]),
        )
        for src, dsts in targets.items()
        if len(dsts) >= min_targets
    ]


def correlate_by_community_id(events: list[CanonicalEvent]) -> dict[str, list[CanonicalEvent]]:
    """Group events from different sensors (Zeek + Suricata) describing the same flow."""
    groups: dict[str, list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if e.community_id:
            groups[e.community_id].append(e)
    return {k: v for k, v in groups.items() if len({e.source for e in v}) > 1}


def analyze_network(events: list[CanonicalEvent]) -> list[NetworkFinding]:
    findings = analyze_alerts(events) + analyze_dns(events) + analyze_scans(events) + analyze_auth(events)
    findings += analyze_lateral(events) + analyze_repeated_connections(events)
    return sorted(findings, key=lambda f: (f.confirmed, f.score), reverse=True)
