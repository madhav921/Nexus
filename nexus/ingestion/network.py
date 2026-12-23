"""Network telemetry adapters: Zeek (JSON or TSV logs), Suricata eve.json, CIC-IDS2017 flow CSVs.

Also implements Community ID v1 flow hashing (https://github.com/corelight/community-id-spec)
so Zeek and Suricata records describing the same flow can be correlated.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import ipaddress
import json
import struct
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from nexus.domain.telemetry import CanonicalEvent, DatasetProvenance, EventType, QuarantinedRecord, Severity
from nexus.ingestion.base import IngestionSource, IngestResult, parse_timestamp

_PROTO = {"tcp": 6, "udp": 17, "sctp": 132, "icmp": 1}


def community_id(
    src_ip: str, dst_ip: str, src_port: int | None, dst_port: int | None, proto: str | int, seed: int = 0
) -> str | None:
    """Community ID v1 for TCP/UDP/SCTP flows. Returns None when inputs are incomplete."""
    proto_num = _PROTO.get(str(proto).lower()) if isinstance(proto, str) else int(proto)
    if proto_num not in (6, 17, 132) or src_port is None or dst_port is None:
        return None
    try:
        sip = ipaddress.ip_address(src_ip).packed
        dip = ipaddress.ip_address(dst_ip).packed
    except ValueError:
        return None
    sport, dport = int(src_port), int(dst_port)
    if (sip, sport) > (dip, dport):
        sip, dip, sport, dport = dip, sip, dport, sport
    data = (
        struct.pack("!H", seed)
        + sip
        + dip
        + struct.pack("!BB", proto_num, 0)
        + struct.pack("!HH", sport, dport)
    )
    return "1:" + base64.b64encode(hashlib.sha1(data, usedforsecurity=False).digest()).decode()


def _int(v: Any) -> int | None:
    try:
        return int(v) if v not in (None, "-", "") else None
    except (TypeError, ValueError):
        return None


class ZeekSource(IngestionSource):
    name = "zeek"
    description = "Zeek conn/dns/http/ssl/notice logs (JSON or TSV)"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        log_type = str(options.get("log_type") or "")
        result = IngestResult()
        fields: list[str] | None = None
        sep = "\t"
        for lineno, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                elif line.startswith("#path"):
                    log_type = line.split(sep)[1]
                continue
            try:
                if line.startswith("{"):
                    rec = json.loads(line)
                elif fields:
                    rec = {
                        k: (None if v in ("-", "(empty)") else v)
                        for k, v in zip(fields, line.split(sep), strict=False)
                    }
                else:
                    raise ValueError("TSV record without #fields header")
                event = self.to_event(rec, log_type or str(rec.get("_path") or "conn"), lineno)
            except (ValueError, KeyError, TypeError) as exc:
                result.quarantined.append(
                    QuarantinedRecord(source=self.name, reason=str(exc), raw=line[:2000], line=lineno)
                )
                continue
            result.events.append(event)
        return result

    def to_event(self, rec: dict[str, Any], log_type: str, lineno: int) -> CanonicalEvent:
        ts = parse_timestamp(rec.get("ts"))
        if ts is None:
            raise ValueError("missing ts")
        src, dst = rec.get("id.orig_h"), rec.get("id.resp_h")
        sport, dport = _int(rec.get("id.orig_p")), _int(rec.get("id.resp_p"))
        proto = rec.get("proto") or ("udp" if log_type == "dns" else "tcp")
        attrs: dict[str, Any] = {"uid": rec.get("uid"), "zeek_log": log_type, "proto": proto}
        etype, sev, msg = EventType.NETWORK_CONNECTION, Severity.INFO, ""
        if log_type == "conn":
            attrs.update(
                {
                    k: rec.get(k)
                    for k in (
                        "service",
                        "duration",
                        "orig_bytes",
                        "resp_bytes",
                        "conn_state",
                        "missed_bytes",
                        "history",
                    )
                    if rec.get(k) is not None
                }
            )
            msg = f"{proto} {src}:{sport} -> {dst}:{dport} state={rec.get('conn_state')} service={rec.get('service')}"
        elif log_type == "dns":
            etype = EventType.DNS
            attrs.update(
                {
                    "query": rec.get("query"),
                    "qtype": rec.get("qtype_name"),
                    "rcode": rec.get("rcode_name"),
                    "answers": rec.get("answers"),
                }
            )
            msg = f"DNS {rec.get('qtype_name')} {rec.get('query')} rcode={rec.get('rcode_name')}"
        elif log_type == "http":
            etype = EventType.HTTP_REQUEST
            status = _int(rec.get("status_code"))
            attrs.update(
                {
                    "method": rec.get("method"),
                    "host": rec.get("host"),
                    "uri": rec.get("uri"),
                    "status_code": status,
                    "user_agent": rec.get("user_agent"),
                }
            )
            sev = Severity.WARNING if status and status >= 400 else Severity.INFO
            msg = f"HTTP {rec.get('method')} {rec.get('host')}{rec.get('uri')} -> {status}"
        elif log_type == "ssl":
            etype = EventType.TLS
            attrs.update(
                {
                    "server_name": rec.get("server_name"),
                    "version": rec.get("version"),
                    "validation_status": rec.get("validation_status"),
                }
            )
            msg = f"TLS {rec.get('version')} sni={rec.get('server_name')} validation={rec.get('validation_status')}"
        elif log_type == "notice":
            etype, sev = EventType.NOTICE, Severity.WARNING
            src, dst = rec.get("src") or src, rec.get("dst") or dst
            attrs.update({"note": rec.get("note"), "sub": rec.get("sub")})
            msg = f"Zeek notice {rec.get('note')}: {rec.get('msg')}"
        else:
            msg = f"zeek {log_type} record"
        cid = rec.get("community_id") or (
            community_id(src, dst, sport, dport, proto) if src and dst else None
        )
        return CanonicalEvent(
            timestamp=ts,
            source="zeek",
            event_type=etype,
            severity=sev,
            message=msg,
            src_ip=src,
            dst_ip=dst,
            src_port=sport,
            dst_port=dport,
            community_id=cid,
            host=src,
            attributes={k: v for k, v in attrs.items() if v is not None},
            raw_ref=f"zeek:{log_type}:{rec.get('uid') or lineno}",
        )


_SURICATA_SEV = {1: Severity.CRITICAL, 2: Severity.ERROR, 3: Severity.WARNING}


class SuricataSource(IngestionSource):
    name = "suricata"
    description = "Suricata eve.json (alert, dns, http, tls, flow)"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        result = IngestResult()
        for lineno, raw in enumerate(lines, start=1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
                result.events.append(self.to_event(rec, lineno))
            except (ValueError, KeyError, TypeError) as exc:
                result.quarantined.append(
                    QuarantinedRecord(source=self.name, reason=str(exc), raw=raw[:2000], line=lineno)
                )
        return result

    def to_event(self, rec: dict[str, Any], lineno: int) -> CanonicalEvent:
        ts = parse_timestamp(rec["timestamp"])
        if ts is None:
            raise ValueError("bad timestamp")
        et = rec.get("event_type", "")
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        sport, dport = _int(rec.get("src_port")), _int(rec.get("dest_port"))
        proto = str(rec.get("proto", "")).lower()
        attrs: dict[str, Any] = {"suricata_event": et, "flow_id": rec.get("flow_id"), "proto": proto}
        etype, sev = EventType.NETWORK_CONNECTION, Severity.INFO
        if et == "alert":
            alert = rec.get("alert", {})
            etype = EventType.IDS_ALERT
            sev = _SURICATA_SEV.get(int(alert.get("severity", 3)), Severity.WARNING)
            attrs.update(
                {
                    "signature": alert.get("signature"),
                    "signature_id": alert.get("signature_id"),
                    "category": alert.get("category"),
                    "action": alert.get("action"),
                    "alert_severity": alert.get("severity"),
                }
            )
            msg = (
                f"IDS alert [{alert.get('signature_id')}] {alert.get('signature')} ({alert.get('category')})"
            )
        elif et == "dns":
            etype = EventType.DNS
            dns = rec.get("dns", {})
            q = dns.get("rrname") or (dns.get("queries") or [{}])[0].get("rrname")
            attrs.update({"query": q, "qtype": dns.get("rrtype"), "rcode": dns.get("rcode")})
            msg = f"DNS {dns.get('type', 'query')} {q}"
        elif et == "http":
            etype = EventType.HTTP_REQUEST
            http = rec.get("http", {})
            status = _int(http.get("status"))
            attrs.update(
                {
                    "method": http.get("http_method"),
                    "host": http.get("hostname"),
                    "uri": http.get("url"),
                    "status_code": status,
                    "user_agent": http.get("http_user_agent"),
                }
            )
            sev = Severity.WARNING if status and status >= 400 else Severity.INFO
            msg = f"HTTP {http.get('http_method')} {http.get('hostname')}{http.get('url')} -> {status}"
        elif et == "tls":
            etype = EventType.TLS
            tls = rec.get("tls", {})
            attrs.update({"server_name": tls.get("sni"), "version": tls.get("version")})
            msg = f"TLS {tls.get('version')} sni={tls.get('sni')}"
        else:
            flow = rec.get("flow", {})
            attrs.update(
                {
                    "state": flow.get("state"),
                    "bytes_toserver": flow.get("bytes_toserver"),
                    "bytes_toclient": flow.get("bytes_toclient"),
                }
            )
            msg = f"{et or 'flow'} {proto} {src}:{sport} -> {dst}:{dport}"
        cid = rec.get("community_id") or (
            community_id(src, dst, sport, dport, proto) if src and dst else None
        )
        return CanonicalEvent(
            timestamp=ts,
            source="suricata",
            event_type=etype,
            severity=sev,
            message=msg,
            src_ip=src,
            dst_ip=dst,
            src_port=sport,
            dst_port=dport,
            community_id=cid,
            host=rec.get("host") or src,
            attributes={k: v for k, v in attrs.items() if v is not None},
            raw_ref=f"suricata:{rec.get('flow_id') or lineno}:{et}:{lineno}",
        )


CICIDS_URL = "https://www.unb.ca/cic/datasets/ids-2017.html"


class CICIDS2017Source(IngestionSource):
    """Labelled CIC-IDS2017 flow CSVs (CICFlowMeter output). For offline evaluation only."""

    name = "cicids2017"
    description = "CIC-IDS2017 labelled network flows (offline evaluation)"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        result = IngestResult()
        limit = int(options.get("limit") or 0)  # type: ignore[call-overload]
        reader = csv.reader(lines)
        header: list[str] | None = None
        for lineno, row in enumerate(reader, start=1):
            if header is None:
                header = [h.strip() for h in row]
                continue
            if limit and len(result.events) >= limit:
                break
            rec = dict(zip(header, (c.strip() for c in row), strict=False))
            try:
                result.events.append(self.to_event(rec, lineno, str(options.get("file_name") or "flows.csv")))
            except (ValueError, KeyError) as exc:
                result.quarantined.append(
                    QuarantinedRecord(
                        source=self.name, reason=str(exc), raw=",".join(row)[:2000], line=lineno
                    )
                )
        return result

    def to_event(self, rec: dict[str, str], lineno: int, file_name: str) -> CanonicalEvent:
        ts = _cic_ts(rec["Timestamp"])
        label = rec.get("Label", "BENIGN")
        src, dst = rec["Source IP"], rec["Destination IP"]
        sport, dport = _int(rec.get("Source Port")), _int(rec.get("Destination Port"))
        proto = _int(rec.get("Protocol")) or 0
        return CanonicalEvent(
            timestamp=ts,
            source="cicids2017",
            event_type=EventType.NETWORK_CONNECTION,
            severity=Severity.INFO,
            message=f"flow proto={proto} {src}:{sport} -> {dst}:{dport}",
            src_ip=src,
            dst_ip=dst,
            src_port=sport,
            dst_port=dport,
            community_id=community_id(src, dst, sport, dport, proto),
            anomaly_label=label.upper() != "BENIGN",
            host=src,
            attributes={
                "label": label,
                "proto": {6: "tcp", 17: "udp"}.get(proto, str(proto)),
                "flow_duration": rec.get("Flow Duration"),
                "fwd_packets": rec.get("Total Fwd Packets"),
                "bwd_packets": rec.get("Total Backward Packets"),
                **_cic_conn_state(rec),
            },
            provenance=DatasetProvenance(
                dataset="CIC-IDS2017",
                url=CICIDS_URL,
                file=file_name,
                line=lineno,
                license="CIC dataset terms — cite Sharafaldin et al., ICISSP 2018",
            ),
            raw_ref=f"cicids2017:{file_name}:{lineno}",
        )


def _cic_conn_state(rec: dict[str, str]) -> dict[str, object]:
    """Approximate a Zeek-style ``conn_state`` from CICFlowMeter counters so the scan heuristics apply.

    No backward packets -> ``S0`` (no reply); a reset answered with at most one packet -> ``REJ``;
    otherwise ``SF``. Marked ``conn_state_derived`` because CICFlowMeter does not record TCP state.
    """
    bwd = _int(rec.get("Total Backward Packets"))
    if bwd is None:
        return {}
    rst = _int(rec.get("RST Flag Count")) or 0
    if bwd == 0:
        state = "S0"
    elif rst > 0 and bwd <= 1:
        state = "REJ"
    else:
        state = "SF"
    return {"conn_state": state, "conn_state_derived": True}


def _cic_ts(raw: str) -> datetime:
    for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise ValueError(f"unparseable CIC timestamp {raw!r}")
