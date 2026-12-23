"""Print the tables of reports/iot23.md from the committed results, or compare a new run with them."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from nexus.evaluation.iot23 import expected_kind

REPORTS = Path(__file__).resolve().parents[1] / "reports"
KINDS = ("c2_beaconing", "port_scan", "traffic_flood")


def load(split: str) -> dict:
    return json.loads((REPORTS / f"iot23_{split}.json").read_text())


def naming(units: list[dict], approach: str = "nexus") -> dict[str, Counter]:
    """Per finding type: windows that carry the label, windows given the name, and both."""
    out = {k: Counter() for k in KINDS}
    for u in units:
        truth = {expected_kind(label) for label in u["labels"]}
        named = set(u["predicted"][approach])
        for k in KINDS:
            out[k]["labelled"] += k in truth
            out[k]["named"] += k in named
            out[k]["right"] += k in truth and k in named
            out[k]["named_on_benign"] += k in named and not u["labels"]
    return out


def tables(split: str) -> str:
    r = load(split)
    flows = sum(c["flows"] for c in r["captures"])
    lines = [
        f"## {split}: {len(r['captures'])} captures, {flows:,} flows, {len(r['units']):,} device-windows",
        "",
        "| approach | found | missed | false alarms | precision | recall | F1 | false-alarm rate |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, s in r["overall"].items():
        lines.append(
            f"| {name} | {s['tp']} | {s['fn']} | {s['fp']} | {s['precision']:.1%} | {s['recall']:.1%} "
            f"| {s['f1']:.3f} | {s['false_positive_rate']:.1%} |"
        )
    lines += [
        "",
        "| capture | family / device | flows | malicious | " + " | ".join(("busy_host_20", "nexus")) + " |",
    ]
    lines += ["|---|---|---|---|---|---|"]
    for c in r["captures"]:
        cells = []
        for a in ("busy_host_20", "nexus"):
            s = c["scores"][a]
            cells.append(f"{s['tp']}/{s['tp'] + s['fn']} found, {s['fp']} false")
        s = c["scores"]["nexus"]
        lines.append(
            f"| {c['capture'].replace('CTU-', '')} | {c['group']} | {c['flows']:,} "
            f"| {s['tp'] + s['fn']}/{c['windows']} | {' | '.join(cells)} |"
        )
    lines += [
        "",
        "| finding | windows with the label | named by Nexus | right | on benign windows |",
        "|---|---|---|---|---|",
    ]
    for k, c in naming(r["units"]).items():
        lines.append(f"| {k} | {c['labelled']} | {c['named']} | {c['right']} | {c['named_on_benign']} |")
    return "\n".join(lines)


def compare(path: Path) -> int:
    new = json.loads(path.read_text())
    old = load(new["split"])
    key = lambda u: (u["capture"], u["host"], u["window"])  # noqa: E731
    a, b = ({key(u): (u["flows"], u["labels"], u["predicted"]) for u in r["units"]} for r in (old, new))
    diff = [k for k in a.keys() | b.keys() if a.get(k) != b.get(k)]
    print(f"{len(a)} committed device-windows, {len(b)} new, {len(diff)} different")
    for k in sorted(diff)[:20]:
        print(" ", k, a.get(k), b.get(k))
    return 1 if diff else 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compare", type=Path)
    args = p.parse_args()
    if args.compare:
        raise SystemExit(compare(args.compare))
    print("\n\n".join(tables(s) for s in ("test", "dev")))
