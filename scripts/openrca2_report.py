#!/usr/bin/env python
"""Print the tables of reports/openrca2.md from the committed result files.

python scripts/openrca2_report.py            # tables and failure groups
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPORTS = Path(__file__).resolve().parents[1] / "reports"
ARMS = {"baseline": "Loudest service", "nexus_no_callpath": "Nexus, call-path analysis off", "nexus": "Nexus"}
ROWS = {
    "exact_match": "**Exact match** (service + fault kind)",
    "any_service_hit": "Correct service named",
    "f1": "F1 over (service, fault kind)",
    "path_reachability": "Path reachability",
    "node_f1": "Propagation graph, node F1",
    "edge_f1": "Propagation graph, edge F1",
    "sql_executable_rate": "Evidence SQL that runs",
    "unadjusted_exact_match": "Exact match against every injected fault, effective or not",
}


def failure_group(r: dict[str, Any]) -> str:
    """Why a case is not an exact match."""
    answer, truth = r["answer"], r["truth"]
    if len(truth) > 1:
        return "Two faults at once, one named"
    _, kind, status = truth[0]
    crash = kind in ("pod_failure", "pod_unavailable")
    network = kind.startswith("network")
    if status == "MISS":
        if crash:
            return "Crashed pod, another service blamed"
        if network:
            return "Network fault, wrong service or no answer"
        return "Other fault, wrong service or no answer"
    if network:
        return "Network fault on the right service, wrong mechanism"
    if kind == "jvm_heap_stress" and answer[1] == "pod_failure":
        return "Heap exhaustion reported as a pod failure"
    return "Other fault on the right service, wrong kind"


def compare(fresh: Path) -> int:
    """Exit status 1 unless a new run gives the same answer and score for every case as the committed one."""
    new = json.loads(fresh.read_text())
    old = json.loads((REPORTS / fresh.name).read_text())

    def key(d: dict[str, Any]) -> dict[tuple[str, str], tuple[Any, ...]]:
        return {(r["case"], r["approach"]): (r["answer"], r["exact_match"], r["f1"]) for r in d["results"]}

    a, b = key(old), key(new)
    different = [k for k in a if k in b and a[k] != b[k]]
    print(f"{fresh.name}: {len(b)} results compared, {len(different)} different, {len(a) - len(b)} not rerun")
    for k in different[:20]:
        print("  ", *k, a[k], "->", b[k])
    return int(bool(different) or not b)


def pct(x: float | None) -> str:
    return "—" if x is None else f"{100 * x:.1f}%"


def main() -> None:
    for split in ("test", "dev"):
        d = json.loads((REPORTS / f"openrca2_{split}.json").read_text())
        s = d["summary"]
        print(f"\n## {split}: {d['cases']} cases, {d['scorer']}, {d['duration_s']} s\n")
        print("| | " + " | ".join(ARMS.values()) + " |\n|---|" + "---|" * len(ARMS))
        for key, label in ROWS.items():
            print(f"| {label} | " + " | ".join(pct(s[a][key]) for a in ARMS) + " |")
        ci = [s[a]["exact_match_ci95"] for a in ARMS]
        print("| Exact match, 95% CI | " + " | ".join(f"{pct(a)} to {pct(b)}" for a, b in ci) + " |")
        print("| Median seconds per case | " + " | ".join(str(s[a]["median_seconds"]) for a in ARMS) + " |")
        print(
            "\nfailed runs",
            {a: s[a]["failed_runs"] for a in ARMS},
            "label mismatches",
            s["nexus"]["label_mismatches"],
        )
        print("\n| System | Cases | " + " | ".join(ARMS.values()) + " |\n|---|---|" + "---|" * len(ARMS))
        for system, by_arm in d["per_system"].items():
            cells = [f"{pct(by_arm[a]['exact_match'])} / {pct(by_arm[a]['any_service_hit'])}" for a in ARMS]
            print(f"| {system} | {by_arm['nexus']['cases']} | " + " | ".join(cells) + " |")
        print("\n| Fault kind | Faults | Exact | Right service, wrong kind | Missed |\n|---|---|---|---|---|")
        for kind, c in d["per_fault_kind"]["nexus"].items():
            print(
                f"| {kind} | {sum(c.values())} | {c.get('HIT', 0)} | {c.get('WRONG_KIND', 0)} | {c.get('MISS', 0)} |"
            )
        nexus = {r["case"]: r for r in d["results"] if r["approach"] == "nexus"}
        base = {r["case"]: r for r in d["results"] if r["approach"] == "nexus_no_callpath"}
        won = sum(nexus[c]["exact_match"] and not base[c]["exact_match"] for c in nexus)
        lost = sum(base[c]["exact_match"] and not nexus[c]["exact_match"] for c in nexus)
        print(f"\npaired against the ablation: {won} cases gained, {lost} lost")
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in nexus.values():
            if not r["exact_match"]:
                groups[failure_group(r)].append(r)
        print(f"\nfailures: {sum(map(len, groups.values()))}")
        for name, rows in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            print(f"- {len(rows)} × {name} {dict(Counter(r['system'] for r in rows))}")
            for r in rows[:2] if split == "test" else []:
                ev = (r["trail"].get("evidence") or [""])[0]
                print(f"    {r['case']}: truth {r['truth']}, answer {r['answer']}; {ev}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--compare":
        raise SystemExit(compare(Path(sys.argv[2])))
    main()
