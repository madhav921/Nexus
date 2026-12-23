"""Host-level evaluation of the network analytics on IoT-23: real Zeek logs from infected and clean IoT devices.

Dataset: Garcia, Parmisano & Erquiaga, *IoT-23* (Stratosphere Laboratory, CTU Prague), doi 10.5281/zenodo.4743746,
version 2 files at https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/. Nothing is redistributed here: the
labelled Zeek ``conn.log`` of each capture is streamed from the authors' server, scored and discarded.

Rules of the evaluation
- The two label columns are cut off each line *before* it reaches the Zeek parser, so detectors cannot see them.
- The unit is one monitored device (a private source address) in one 5-minute window of one capture. It is malicious
  when at least one of its flows is labelled malicious, and flagged when a finding names it as the source.
- Captures are split by malware family (and by device for clean captures) with a fixed hash, so the held-out
  families were never looked at while thresholds were chosen.
- Primary comparison, fixed before the held-out run: F1 of ``nexus`` against ``busy_host_20``, the connection-count
  baseline that did best on the development captures.
- Files above ``MAX_BYTES`` are sampled with evenly spaced byte ranges; smaller files are read completely.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
from pathlib import Path
from typing import Any

import httpx

from nexus.domain.telemetry import CanonicalEvent
from nexus.ingestion.network import ZeekSource
from nexus.intelligence.network_analysis import (
    FAILED_CONN_STATES,
    NetworkFinding,
    analyze_lateral,
    analyze_network,
    is_internal,
)

BASE_URL = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/"
SALT = "nexus-iot23-v1:"
DEV_FAMILIES, DEV_DEVICES = 4, 1
CHUNKS, CHUNK_BYTES = 12, 4_000_000
MAX_BYTES = CHUNKS * CHUNK_BYTES
WINDOW_MINUTES = 5
ZEEK_CONN_COLUMNS = 21  # everything after the 21st column is a label

# capture -> malware family. Okiru is a Mirai variant and capture 36-1 has the same binary hash as 7-1.
MALWARE = {
    "1-1": "hide-and-seek", "3-1": "muhstik", "7-1": "mirai", "8-1": "hakai", "9-1": "hajime",
    "17-1": "kenjiro", "20-1": "torii", "21-1": "torii", "33-1": "kenjiro", "34-1": "mirai",
    "35-1": "mirai", "36-1": "mirai", "39-1": "ircbot", "42-1": "trojan", "43-1": "mirai",
    "44-1": "mirai", "48-1": "mirai", "49-1": "mirai", "52-1": "mirai", "60-1": "gafgyt",
}  # fmt: skip
# Honeypot-Capture-7-1 is left out: in v2 its date, host, size and duration are those of Malware-Capture-7-1.
BENIGN = {
    "4-1": "philips-hue", "5-1": "amazon-echo", "7-2": "somfy-lock", "7-3": "somfy-lock",
    "7-4": "somfy-lock", "7-5": "somfy-lock", "7-6": "somfy-lock",
}  # fmt: skip


@dataclass(frozen=True)
class Capture:
    name: str
    group: str
    malware: bool


def _order(groups: Iterable[str]) -> list[str]:
    return sorted(set(groups), key=lambda g: sha256((SALT + g).encode()).hexdigest())


def captures(split: str) -> list[Capture]:
    dev = {*_order(MALWARE.values())[:DEV_FAMILIES], *_order(BENIGN.values())[:DEV_DEVICES]}
    every = [Capture(f"CTU-IoT-Malware-Capture-{k}", g, True) for k, g in MALWARE.items()]
    every += [Capture(f"CTU-Honeypot-Capture-{k}", g, False) for k, g in BENIGN.items()]
    return [c for c in every if (c.group in dev) == (split == "dev")]


# ------------------------------------------------------------------------------------------------ reading
def _request(method: str, url: str, headers: dict[str, str] | None = None) -> httpx.Response:
    for attempt in range(4):
        try:
            r = httpx.request(method, url, headers=headers, timeout=120, follow_redirects=True)
            r.raise_for_status()
            return r
        except httpx.HTTPError:
            if attempt == 3:
                raise
            time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


def _get(url: str, byte_range: tuple[int, int] | None = None) -> bytes:
    if byte_range is None:
        return _request("GET", url).content
    r = _request("GET", url, {"Range": f"bytes={byte_range[0]}-{byte_range[1]}"})
    if r.status_code != 206:
        raise RuntimeError(f"server ignored the byte range for {url}")
    return r.content


def _size(url: str) -> int:
    return int(_request("HEAD", url, {"Accept-Encoding": "identity"}).headers["Content-Length"])


def read_capture(name: str) -> tuple[list[str], int, int]:
    """Labelled log lines, bytes read, file size."""
    page = _get(f"{BASE_URL}{name}/").decode(errors="replace")
    files = [f for f in re.findall(r'href="([^"/]*labeled)"', page) if "conn" in f]
    if len(files) != 1:
        raise RuntimeError(f"{name}: expected one labelled conn log, found {files}")
    url = f"{BASE_URL}{name}/{files[0]}"
    size = _size(url)
    if size <= MAX_BYTES:
        return _get(url).decode(errors="replace").splitlines(), size, size
    lines = [ln for ln in _get(url, (0, 4095)).decode(errors="replace").splitlines() if ln.startswith("#")]
    step = (size - CHUNK_BYTES) // (CHUNKS - 1)
    for i in range(CHUNKS):
        text = _get(url, (i * step, i * step + CHUNK_BYTES - 1)).decode(errors="replace")
        lines += [ln for ln in text.split("\n")[1:-1] if not ln.startswith("#")]
    return lines, CHUNKS * CHUNK_BYTES, size


def split_label(line: str) -> tuple[str, str]:
    """(line without its labels, label). Benign is the empty string."""
    parts = line.split("\t")
    tail = re.split(r"\s{2,}|\t", "\t".join(parts[ZEEK_CONN_COLUMNS - 1 :]).strip())
    bare = "\t".join([*parts[: ZEEK_CONN_COLUMNS - 1], tail[0]])
    if len(tail) < 2 or tail[1].lower() == "benign":
        return bare, ""
    detail = tail[2] if len(tail) > 2 and tail[2] not in ("-", "") else tail[1]
    return bare, detail


def parse(lines: Iterable[str]) -> tuple[list[CanonicalEvent], list[str], int]:
    """Events and their labels, aligned. The parser is given only unlabelled lines."""
    bare, labels = [], []
    for ln in lines:
        if ln.startswith("#fields"):
            bare.append("\t".join(re.split(r"\s{2,}|\t", ln)[: ZEEK_CONN_COLUMNS + 1]))
        elif ln.startswith("#"):
            bare.append(ln)
        elif ln:
            b, label = split_label(ln)
            bare.append(b)
            labels.append(label)
    result = ZeekSource().parse_lines(bare, log_type="conn")
    bad = {q.line for q in result.quarantined}
    kept, i = [], 0
    for lineno, b in enumerate(bare, start=1):
        if b.startswith("#"):
            continue
        if lineno not in bad:
            kept.append(labels[i])
        i += 1
    if len(kept) != len(result.events):
        raise RuntimeError("labels and events are out of step")
    return result.events, kept, len(bad)


# ------------------------------------------------------------------------------------------------ scoring
@dataclass
class Unit:
    capture: str
    group: str
    host: str
    window: str
    flows: int = 0
    labels: Counter[str] = field(default_factory=Counter)
    predicted: dict[str, list[str]] = field(default_factory=dict)


Detector = Callable[[list[CanonicalEvent]], list[NetworkFinding]]


def busy_host(events: list[CanonicalEvent], min_connections: int = 100) -> list[NetworkFinding]:
    """Baseline: flag any source that opens many connections in the window."""
    n = Counter(e.src_ip for e in events if e.src_ip)
    return [
        NetworkFinding("busy_host", False, f"{h}: {c} connections", h, None, float(c))
        for h, c in n.items()
        if c >= min_connections
    ]


def previous_nexus(events: list[CanonicalEvent]) -> list[NetworkFinding]:
    """Ablation: the network analytics as they were before this evaluation (no C2 or flood detector, and a scan rule
    that counted distinct hosts regardless of port)."""
    seen: dict[str, tuple[set[int | None], set[str | None], list[bool]]] = defaultdict(
        lambda: (set(), set(), [])
    )
    for e in events:
        ports, hosts, failed = seen[e.src_ip or ""]
        ports.add(e.dst_port)
        hosts.add(e.dst_ip)
        failed.append(str(e.attributes.get("conn_state", "")) in FAILED_CONN_STATES)
    scans = [
        NetworkFinding("port_scan", False, "", src, None, 1.0)
        for src, (ports, hosts, failed) in seen.items()
        if (len(ports) >= 25 or len(hosts) >= 15) and sum(failed) / len(failed) >= 0.5
    ]
    return scans + analyze_lateral(events)


APPROACHES: dict[str, Detector] = {
    **{f"busy_host_{n}": partial(busy_host, min_connections=n) for n in (20, 50, 100, 300)},
    "previous_nexus": previous_nexus,
    "nexus": analyze_network,
}


def expected_kind(label: str) -> str | None:
    """The finding a label should lead to; None when no detector claims to cover it."""
    low = label.lower()
    if "ddos" in low:
        return "traffic_flood"
    if "c&c" in low or "command-and-control" in low:
        return "c2_beaconing"
    if ("scan" in low and "reflection" not in low) or low == "okiru":
        return "port_scan"
    return None


def score_capture(cap: Capture, events: list[CanonicalEvent], labels: list[str]) -> list[Unit]:
    windows: dict[int, list[int]] = defaultdict(list)
    for i, e in enumerate(events):
        windows[int(e.timestamp.timestamp()) // (WINDOW_MINUTES * 60)].append(i)
    units: list[Unit] = []
    for w, idx in sorted(windows.items()):
        evs = [events[i] for i in idx]
        here: dict[str, Unit] = {}
        for i in idx:
            host = events[i].src_ip or ""
            if not is_internal(host):
                continue
            stamp = datetime.fromtimestamp(w * WINDOW_MINUTES * 60, UTC).isoformat()
            u = here.setdefault(host, Unit(cap.name, cap.group, host, stamp))
            u.flows += 1
            if labels[i]:
                u.labels[labels[i]] += 1
        for name, detect in APPROACHES.items():
            kinds: dict[str, set[str]] = defaultdict(set)
            for f in detect(evs):
                kinds[f.src or ""].add(f.kind)
            for host, u in here.items():
                u.predicted[name] = sorted(kinds.get(host, ()))
        units += here.values()
    return units


def _run_one(cap: Capture) -> tuple[dict[str, Any], list[Unit]]:
    lines, read, size = read_capture(cap.name)
    events, labels, bad = parse(lines)
    times = [e.timestamp.timestamp() for e in events]
    meta = {
        "capture": cap.name,
        "group": cap.group,
        "malware": cap.malware,
        "bytes_read": read,
        "file_bytes": size,
        "flows": len(events),
        "quarantined": bad,
        "hours_spanned": round((max(times) - min(times)) / 3600, 2),
        "flow_labels": dict(Counter(lab or "Benign" for lab in labels).most_common()),
    }
    return meta, score_capture(cap, events, labels)


def _rate(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def summarize(units: list[Unit]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in APPROACHES:
        c = Counter((bool(u.labels), bool(u.predicted[name])) for u in units)
        tp, fn, fp, tn = c[True, True], c[True, False], c[False, True], c[False, False]
        precision, recall = _rate(tp, tp + fp), _rate(tp, tp + fn)
        per_capture = defaultdict(list)
        for u in units:
            if u.labels:
                per_capture[u.capture].append(bool(u.predicted[name]))
        types: dict[str, Counter[str]] = defaultdict(Counter)
        for u in units:
            for kind in {k for k in map(expected_kind, u.labels) if k}:
                types[kind]["windows"] += 1
                types[kind]["named"] += kind in u.predicted[name]
        out[name] = {
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "precision": precision,
            "recall": recall,
            "f1": _rate(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": _rate(fp, fp + tn),
            "mean_recall_per_capture": round(
                sum(sum(v) / len(v) for v in per_capture.values()) / len(per_capture), 4
            )
            if per_capture
            else None,
            "attack_type_named": {k: dict(v) for k, v in sorted(types.items())},
        }
    return out


def run(split: str, workers: int = 4) -> dict[str, Any]:
    started = time.perf_counter()
    caps = captures(split)
    with ProcessPoolExecutor(workers) as pool:
        results = list(pool.map(_run_one, caps))
    units = [u for _, us in results for u in us]
    clean = {c.name for c in caps if not c.malware}
    return {
        "dataset": "IoT-23 v2",
        "dataset_url": BASE_URL,
        "split": split,
        "window_minutes": WINDOW_MINUTES,
        "duration_s": round(time.perf_counter() - started, 1),
        "captures": [{**meta, "windows": len(us), "scores": summarize(us)} for meta, us in results],
        "overall": summarize(units),
        "clean_devices": summarize([u for u in units if u.capture in clean]),
        "units": [vars(u) | {"labels": dict(u.labels)} for u in units],
    }


def render_summary(report: dict[str, Any]) -> str:
    lines = [
        f"IoT-23 {report['split']}: {len(report['captures'])} captures, "
        f"{sum(c['flows'] for c in report['captures']):,} flows, {len(report['units'])} device-windows",
        "",
        "| approach | precision | recall | F1 | false-positive rate | mean recall per capture |",
        "|---|---|---|---|---|---|",
    ]
    for name, r in report["overall"].items():
        keys = ("precision", "recall", "f1", "false_positive_rate", "mean_recall_per_capture")
        lines.append(f"| {name} | " + " | ".join(str(r[k]) for k in keys) + " |")
    return "\n".join(lines)


def write_results(report: dict[str, Any], out_dir: str | Path = "reports") -> Path:
    path = Path(out_dir) / f"iot23_{report['split']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=1) + "\n")
    return path
