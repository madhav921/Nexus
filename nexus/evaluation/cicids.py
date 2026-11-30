"""Offline flow-level evaluation of the network analytics on labelled CIC-IDS2017 flows.

The dataset is not redistributed: download the *GeneratedLabelledFlows* (TrafficLabelling) CSVs from
https://www.unb.ca/cic/datasets/ids-2017.html (they carry Source/Destination IP columns, which the
MachineLearningCSV variant lacks) and pass the files to ``nexus eval-cicids``.

Method: flows are bucketed into fixed time windows and ``analyze_network`` runs on each window exactly as it does
during an investigation. A flow is *predicted malicious* when a finding in its window names its source IP and,
for findings with a destination, its destination IP. Predictions are compared with the dataset's ``Label``
column (anything other than ``BENIGN`` is an attack). Per-label recall shows which attack families the
heuristics cover; families without a matching detector (e.g. DoS floods, web attacks, botnet C2) are expected to
score low and are reported, not hidden.
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from nexus.domain.telemetry import CanonicalEvent
from nexus.ingestion.network import CICIDS_URL, CICIDS2017Source
from nexus.intelligence.network_analysis import NetworkFinding, analyze_network

DISCLAIMER = (
    "Heuristic network analytics evaluated offline on CIC-IDS2017 labelled flows. CICFlowMeter does not record "
    "TCP connection state, so conn_state is approximated from packet/flag counters; results reflect that "
    "approximation and the windowing parameters, not a production IDS."
)


@dataclass
class _Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    by_label: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    finding_kinds: Counter[str] = field(default_factory=Counter)
    windows: int = 0
    flows: int = 0
    quarantined: int = 0

    def add(self, label: str, actual: bool, predicted: bool) -> None:
        self.flows += 1
        self.by_label[label]["total"] += 1
        if predicted:
            self.by_label[label]["flagged"] += 1
        if actual and predicted:
            self.tp += 1
        elif actual:
            self.fn += 1
        elif predicted:
            self.fp += 1
        else:
            self.tn += 1


def _window_key(ts: datetime, minutes: int) -> datetime:
    base = ts.astimezone(UTC).replace(second=0, microsecond=0)
    return base - timedelta(minutes=base.minute % minutes)


def _matches(e: CanonicalEvent, findings: list[NetworkFinding]) -> bool:
    return any(f.src is not None and f.src == e.src_ip and f.dst in (None, e.dst_ip) for f in findings)


def evaluate_events(events: Iterable[CanonicalEvent], window_minutes: int = 5) -> _Counts:
    if window_minutes < 1:
        raise ValueError("window_minutes must be >= 1")
    windows: dict[datetime, list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        windows[_window_key(e.timestamp, window_minutes)].append(e)
    counts = _Counts(windows=len(windows))
    for _, evs in sorted(windows.items()):
        findings = analyze_network(evs)
        counts.finding_kinds.update(f.kind for f in findings)
        for e in evs:
            label = str(e.attributes.get("label") or ("ATTACK" if e.anomaly_label else "BENIGN"))
            counts.add(label, bool(e.anomaly_label), _matches(e, findings))
    return counts


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def summarize(c: _Counts) -> dict[str, Any]:
    precision = _ratio(c.tp, c.tp + c.fp)
    recall = _ratio(c.tp, c.tp + c.fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {
        "flows": c.flows,
        "windows": c.windows,
        "quarantined": c.quarantined,
        "attack_flows": c.tp + c.fn,
        "benign_flows": c.fp + c.tn,
        "confusion": {"tp": c.tp, "fp": c.fp, "fn": c.fn, "tn": c.tn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(c.fp, c.fp + c.tn),
        "accuracy": _ratio(c.tp + c.tn, c.flows),
        "per_label": {
            label: {
                "flows": cnt["total"],
                "flagged": cnt["flagged"],
                "flag_rate": _ratio(cnt["flagged"], cnt["total"]),
            }
            for label, cnt in sorted(c.by_label.items(), key=lambda kv: -kv[1]["total"])
        },
        "finding_kinds": dict(c.finding_kinds.most_common()),
    }


def evaluate_files(paths: list[Path], window_minutes: int = 5, limit: int = 0) -> dict[str, Any]:
    """Evaluate each CSV separately (they are per-day captures) and in aggregate."""
    started = time.perf_counter()
    source = CICIDS2017Source()
    total = _Counts()
    per_file: dict[str, Any] = {}
    for path in paths:
        with path.open(encoding="utf-8", errors="replace", newline="") as fh:
            parsed = source.parse_lines(fh, limit=limit, file_name=path.name)
        c = evaluate_events(parsed.events, window_minutes)
        c.quarantined = len(parsed.quarantined)
        per_file[path.name] = summarize(c)
        total.tp += c.tp
        total.fp += c.fp
        total.fn += c.fn
        total.tn += c.tn
        total.flows += c.flows
        total.windows += c.windows
        total.quarantined += c.quarantined
        total.finding_kinds.update(c.finding_kinds)
        for label, cnt in c.by_label.items():
            total.by_label[label].update(cnt)
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "dataset": "CIC-IDS2017",
        "dataset_url": CICIDS_URL,
        "files": [p.name for p in paths],
        "window_minutes": window_minutes,
        "limit_per_file": limit or None,
        "duration_s": round(time.perf_counter() - started, 2),
        "overall": summarize(total),
        "per_file": per_file,
        "disclaimer": DISCLAIMER,
    }


def render_markdown(report: dict[str, Any]) -> str:
    o = report["overall"]
    lines = [
        "# CIC-IDS2017 flow-level evaluation",
        "",
        f"Generated {report['generated_at']} — {o['flows']} flows from {len(report['files'])} file(s), "
        f"{report['window_minutes']}-minute windows, {report['duration_s']}s.",
        "",
        f"> {report['disclaimer']}",
        "",
        "| metric | value |",
        "|---|---|",
    ]
    for k in ("precision", "recall", "f1", "false_positive_rate", "accuracy", "attack_flows", "benign_flows"):
        lines.append(f"| {k} | {o[k]} |")
    cm = o["confusion"]
    lines += ["", f"Confusion: TP={cm['tp']} FP={cm['fp']} FN={cm['fn']} TN={cm['tn']}", ""]
    lines += ["## Per label", "", "| label | flows | flagged | flag rate |", "|---|---|---|---|"]
    for label, v in o["per_label"].items():
        lines.append(f"| {label} | {v['flows']} | {v['flagged']} | {v['flag_rate']} |")
    lines += ["", "## Findings by kind", "", "| kind | count |", "|---|---|"]
    lines += [f"| {k} | {n} |" for k, n in o["finding_kinds"].items()]
    return "\n".join(lines) + "\n"


def write_cicids_report(report: dict[str, Any], out_dir: str | Path = "reports") -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    j, m = out / "cicids2017.json", out / "cicids2017.md"
    j.write_text(json.dumps(report, indent=2, default=str))
    m.write_text(render_markdown(report))
    return j, m
