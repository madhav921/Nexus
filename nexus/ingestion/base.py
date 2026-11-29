"""Common ingestion interface and parsing helpers shared by every source adapter."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from nexus.domain.telemetry import (
    CanonicalEvent,
    ChangeEvent,
    MetricPoint,
    QuarantinedRecord,
    Severity,
    Span,
)


@dataclass
class IngestResult:
    events: list[CanonicalEvent] = field(default_factory=list)
    metrics: list[MetricPoint] = field(default_factory=list)
    spans: list[Span] = field(default_factory=list)
    changes: list[ChangeEvent] = field(default_factory=list)
    quarantined: list[QuarantinedRecord] = field(default_factory=list)

    def extend(self, other: IngestResult) -> None:
        self.events += other.events
        self.metrics += other.metrics
        self.spans += other.spans
        self.changes += other.changes
        self.quarantined += other.quarantined

    @property
    def counts(self) -> dict[str, int]:
        return {
            "events": len(self.events),
            "metrics": len(self.metrics),
            "spans": len(self.spans),
            "changes": len(self.changes),
            "quarantined": len(self.quarantined),
        }


class IngestionSource(ABC):
    """Every source parses an iterable of raw lines into canonical records.

    Sources never fabricate missing fields; unparseable records are quarantined with a reason.
    """

    name: str = "base"
    description: str = ""

    @abstractmethod
    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult: ...


# ---------------------------------------------------------------------------- helpers

_TS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "iso"),
    (re.compile(r"\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}"), "%y/%m/%d %H:%M:%S"),  # Spark
    (
        re.compile(r"\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}"),
        "%d/%b/%Y:%H:%M:%S %z",
    ),  # nginx/apache
    (re.compile(r"[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}"), "syslog"),
]


def parse_timestamp(value: str | float | int | None, default_year: int | None = None) -> datetime | None:
    """Parse common timestamp formats into aware UTC datetimes. Returns None when not parseable."""
    if value is None or value == "":
        return None
    if isinstance(value, int | float):
        v = float(value)
        if v > 1e17:
            v /= 1e9  # nanoseconds
        elif v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1e3
        return datetime.fromtimestamp(v, UTC)
    text = value.strip()
    try:
        return parse_timestamp(float(text))
    except ValueError:
        pass
    for pattern, fmt in _TS_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        raw = m.group(0)
        try:
            if fmt == "iso":
                raw = raw.replace(",", ".").replace(" ", "T", 1).replace("Z", "+00:00")
                if re.search(r"[+-]\d{4}$", raw):
                    raw = raw[:-2] + ":" + raw[-2:]
                dt = datetime.fromisoformat(raw)
            elif fmt == "syslog":
                year = default_year or datetime.now(UTC).year
                dt = datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
            else:
                dt = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return None


_SEV_RE = re.compile(
    r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|SEVERE|CRIT(?:ICAL)?|FATAL|FAILURE|EMERG|ALERT)\b"
)


def detect_severity(text: str) -> Severity | None:
    m = _SEV_RE.search(text[:200])
    return Severity.parse(m.group(1)) if m else None


_ERROR_CODE_RE = re.compile(
    r"\b(?:HTTP[ /])?(5\d\d|4\d\d)\b|\b([A-Z][A-Z0-9_]{3,}(?:ERROR|EXCEPTION|TIMEOUT|REFUSED))\b|"
    r"\b(\w+(?:Exception|Error))\b"
)


def extract_error_code(text: str) -> str | None:
    m = _ERROR_CODE_RE.search(text)
    if not m:
        return None
    return next(g for g in m.groups() if g)
