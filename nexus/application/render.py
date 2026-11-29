"""Render an IncidentReport as Markdown (CLI output, exports, tickets)."""

from __future__ import annotations

from typing import Any

KIND_LABEL = {
    "observed_fact": "observed",
    "derived_correlation": "correlation",
    "ai_hypothesis": "AI hypothesis",
    "verified_conclusion": "VERIFIED",
    "unknown": "unknown",
}


def report_markdown(
    report: dict[str, Any], evidence: dict[str, dict[str, Any]] | None = None, max_hyp: int = 5
) -> str:
    ev = evidence or {}
    lines = [
        f"# {report['title']}",
        "",
        f"**Severity:** {report['severity']} · **Domain:** {report['domain']} · **Category:** {report['category']} · "
        f"**Mode:** {report['mode']}",
        "",
    ]
    if report.get("onset"):
        lines.append(f"**Onset (earliest observed failure):** {report['onset']}")
    if report.get("affected_services"):
        lines.append(f"**Affected:** {', '.join(report['affected_services'])}")
    if report.get("symptom_services"):
        lines.append(f"**Likely symptoms (downstream):** {', '.join(report['symptom_services'])}")
    lines += ["", "## Summary", "", report["summary"], "", "## Hypotheses", ""]
    for i, h in enumerate(report.get("hypotheses", [])[:max_hyp], 1):
        lines.append(
            f"### {i}. {h['category']} @ {h['component']} — {h['status']} "
            f"(evidence strength: {h['confidence']}, score {h['support_score']}, {KIND_LABEL.get(h['kind'], h['kind'])})"
        )
        lines.append(h["description"])
        for label, key in (
            ("Supporting", "supporting_evidence"),
            ("Contradicting", "contradicting_evidence"),
        ):
            ids = h.get(key) or []
            if ids:
                lines.append(f"- **{label}:**")
                for eid in ids[:6]:
                    e = ev.get(eid)
                    lines.append(
                        f"  - `{eid}` "
                        + (
                            f"[{e['signal']}/{KIND_LABEL.get(e['kind'], e['kind'])}] {e['summary'][:220]}"
                            if e
                            else ""
                        )
                    )
        if h.get("missing_evidence"):
            lines.append(f"- **Missing evidence:** {'; '.join(h['missing_evidence'])}")
        if h.get("next_action"):
            lines.append(f"- **Next action:** {h['next_action']}")
        lines.append("")
    if report.get("preceding_changes"):
        lines += (
            ["## Changes before onset (correlation only)", ""]
            + [f"- {c}" for c in report["preceding_changes"]]
            + [""]
        )
    if report.get("similar_incidents"):
        lines += (
            ["## Similar historical incidents", ""]
            + [
                f"- {s['incident_ref']}: {s['title']} (root cause: {s.get('root_cause_category')}; resolution: {s.get('resolution')})"
                for s in report["similar_incidents"][:3]
            ]
            + [""]
        )
    rem = report.get("remediation") or {}
    if rem.get("actions"):
        lines += ["## Remediation (requires approval)", ""]
        for a in rem["actions"]:
            lines.append(
                f"- `{a['action_id']}` **{a['action_type']}** on `{a['target']}` — risk {a['risk']}, "
                f"approval {a['approval_status']}, execution {a['execution_status']}. Expected: {a['expected_result']}"
            )
        lines.append("")
    ver = report.get("verification")
    if ver:
        lines += ["## Recovery verification", "", f"**{ver['outcome']}** — {ver['summary']}", ""]
    if report.get("timeline"):
        lines += (
            ["## Timeline", ""]
            + [
                f"- {t['timestamp']} [{t['signal']}] {t.get('service') or ''}: {t['label'][:160]}"
                for t in report["timeline"][:25]
            ]
            + [""]
        )
    if report.get("unknowns"):
        lines += ["## Unknowns", ""] + [f"- {u}" for u in report["unknowns"]] + [""]
    lines += ["## Caveats", ""] + [f"- {c}" for c in report.get("caveats", [])]
    return "\n".join(lines) + "\n"
