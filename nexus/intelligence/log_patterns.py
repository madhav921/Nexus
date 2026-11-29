"""Drain3-based log template mining, error grouping, frequency and novelty analysis."""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig

from nexus.domain.telemetry import CanonicalEvent, Severity

_MASKS = [
    (r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", "UUID"),
    (r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", "IP"),
    (r"blk_-?\d+", "BLOCK"),
    (r"\b0x[0-9a-fA-F]+\b", "HEX"),
    (r"\b[0-9a-f]{16,64}\b", "ID"),
    (r"\b\d+(?:\.\d+)?(?:ms|s|MB|KB|GB|%)?\b", "NUM"),
]


def _config() -> TemplateMinerConfig:
    cfg = TemplateMinerConfig()
    cfg.drain_sim_th = 0.5
    cfg.drain_depth = 4
    cfg.drain_max_children = 100
    cfg.mask_prefix = "<"
    cfg.mask_suffix = ">"
    from drain3.masking import MaskingInstruction

    cfg.masking_instructions = [MaskingInstruction(p, n) for p, n in _MASKS]
    cfg.profiling_enabled = False
    return cfg


def template_id(template: str) -> str:
    return "tpl_" + hashlib.sha1(template.encode(), usedforsecurity=False).hexdigest()[:12]


@dataclass
class PatternStats:
    template_id: str
    template: str
    count: int = 0
    services: Counter[str] = field(default_factory=Counter)
    max_severity: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    sample_event_ids: list[str] = field(default_factory=list)
    early: list[datetime] = field(default_factory=list)  # earliest few timestamps, for burst-onset estimation
    error_codes: Counter[str] = field(default_factory=Counter)


class LogPatternAnalyzer:
    """Stateless per call: mines templates over the given events (baseline + incident windows)."""

    def __init__(self) -> None:
        self.miner = TemplateMiner(config=_config())

    def mine(self, events: list[CanonicalEvent]) -> list[CanonicalEvent]:
        for e in events:
            first_line = e.message.split("\n", 1)[0][:1000]
            res = self.miner.add_log_message(first_line)
            tpl = res["template_mined"]
            e.template = tpl
            e.template_id = template_id(tpl)
        # second pass: templates may have generalised after more messages, refresh assignments
        for e in events:
            cluster = self.miner.match(e.message.split("\n", 1)[0][:1000])
            if cluster is not None:
                e.template = cluster.get_template()
                e.template_id = template_id(e.template)
        return events

    @staticmethod
    def stats(events: list[CanonicalEvent], samples: int = 5) -> dict[str, PatternStats]:
        out: dict[str, PatternStats] = {}
        for e in events:
            if not e.template_id or not e.template:
                continue
            st = out.setdefault(e.template_id, PatternStats(e.template_id, e.template))
            st.count += 1
            if e.service:
                st.services[e.service] += 1
            st.max_severity = max(st.max_severity, int(e.severity or 0))
            st.first_seen = e.timestamp if st.first_seen is None else min(st.first_seen, e.timestamp)
            st.last_seen = e.timestamp if st.last_seen is None else max(st.last_seen, e.timestamp)
            st.early = sorted([*st.early, e.timestamp])[:3]
            if len(st.sample_event_ids) < samples:
                st.sample_event_ids.append(e.event_id)
            if e.error_code:
                st.error_codes[e.error_code] += 1
        return out


@dataclass
class PatternDelta:
    stats: PatternStats
    baseline_count: int
    incident_count: int
    rate_ratio: float
    novel: bool


def compare_windows(
    baseline: dict[str, PatternStats],
    incident: dict[str, PatternStats],
    baseline_seconds: float,
    incident_seconds: float,
) -> list[PatternDelta]:
    """Rank templates by how much their rate rose in the incident window relative to baseline."""
    deltas = []
    for tid, st in incident.items():
        b = baseline.get(tid)
        b_count = b.count if b else 0
        b_rate = (b_count + 0.5) / max(baseline_seconds, 1.0)  # +0.5 smoothing avoids division by zero
        i_rate = st.count / max(incident_seconds, 1.0)
        deltas.append(PatternDelta(st, b_count, st.count, i_rate / b_rate, novel=b_count == 0))
    deltas.sort(
        key=lambda d: (d.stats.max_severity >= Severity.ERROR, d.rate_ratio, d.incident_count), reverse=True
    )
    return deltas


def error_signature(e: CanonicalEvent) -> str:
    """Stable signature for grouping: service + error code/exception + template id."""
    exc = None
    m = re.search(r"\b(\w+(?:Exception|Error))\b", e.message)
    if m:
        exc = m.group(1)
    return "|".join(str(x) for x in (e.service or "-", e.error_code or exc or "-", e.template_id or "-"))


def group_errors(events: list[CanonicalEvent]) -> dict[str, list[CanonicalEvent]]:
    groups: dict[str, list[CanonicalEvent]] = defaultdict(list)
    for e in events:
        if e.severity is not None and e.severity >= Severity.ERROR:
            groups[error_signature(e)].append(e)
    return dict(sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True))


def dedupe(events: list[CanonicalEvent]) -> list[CanonicalEvent]:
    seen: set[str] = set()
    out = []
    for e in events:
        if e.event_id in seen:
            continue
        seen.add(e.event_id)
        out.append(e)
    return out


def burst_onset(st: PatternStats) -> datetime | None:
    """Onset of a pattern = its 3rd occurrence (robust to one-off background occurrences)."""
    return st.early[-1] if st.early else st.first_seen
