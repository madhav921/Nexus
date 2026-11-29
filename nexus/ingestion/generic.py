"""Generic application log ingestion: JSON-lines (structured app logs) and plain text logs.

This is the adapter that makes Nexus usable on any project's logs without the full stack:
``nexus ingest app.log --service checkout``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from nexus.domain.telemetry import CanonicalEvent, EventType, QuarantinedRecord, Severity
from nexus.ingestion.base import (
    IngestionSource,
    IngestResult,
    detect_severity,
    extract_error_code,
    parse_timestamp,
)

_TS_KEYS = ("timestamp", "@timestamp", "time", "ts", "date", "datetime", "asctime", "created")
_MSG_KEYS = ("message", "msg", "log", "event", "body", "text")
_SEV_KEYS = ("level", "severity", "levelname", "log.level", "lvl", "loglevel")
_SVC_KEYS = ("service", "service.name", "service_name", "app", "application", "logger", "name")
_TRACE_KEYS = ("trace_id", "traceId", "trace.id", "otelTraceID", "dd.trace_id")
_SPAN_KEYS = ("span_id", "spanId", "span.id", "otelSpanID")
_REQ_KEYS = ("request_id", "requestId", "req_id", "correlation_id", "x_request_id")
_HOST_KEYS = ("host", "hostname", "host.name", "pod", "instance")


def _get(d: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
        if "." in k:
            cur: Any = d
            for part in k.split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if cur not in (None, ""):
                return cur
    return None


class GenericLogSource(IngestionSource):
    name = "generic"
    description = "JSON-lines or plain-text application logs with automatic field detection"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        service = options.get("service")
        host = options.get("host")
        environment = options.get("environment")
        source_name = str(options.get("source_name") or self.name)
        result = IngestResult()
        last_ts = None
        for lineno, raw in enumerate(lines, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            if line.lstrip().startswith("{"):
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    result.quarantined.append(
                        QuarantinedRecord(
                            source=source_name, reason=f"invalid json: {exc}", raw=line[:2000], line=lineno
                        )
                    )
                    continue
                event = self._from_json(obj, source_name, lineno)
                if event is None:
                    result.quarantined.append(
                        QuarantinedRecord(
                            source=source_name, reason="no parseable timestamp", raw=line[:2000], line=lineno
                        )
                    )
                    continue
            else:
                ts = parse_timestamp(line)
                if ts is None:
                    if last_ts is not None and result.events and line[:1] in (" ", "\t"):
                        # continuation line (e.g. a stack trace) — attach to previous event
                        prev = result.events[-1]
                        prev.message = (prev.message + "\n" + line)[:8000]
                        if prev.event_type == EventType.LOG and (
                            "Traceback" in prev.message or "Exception" in line
                        ):
                            prev.event_type = EventType.EXCEPTION
                        continue
                    result.quarantined.append(
                        QuarantinedRecord(
                            source=source_name, reason="no parseable timestamp", raw=line[:2000], line=lineno
                        )
                    )
                    continue
                sev = detect_severity(line)
                event = CanonicalEvent(
                    timestamp=ts,
                    source=source_name,
                    severity=sev,
                    message=strip_prefix(line)[:8000],
                    error_code=extract_error_code(line) if sev and sev >= Severity.WARNING else None,
                    event_type=EventType.EXCEPTION
                    if "Exception" in line or "Traceback" in line
                    else EventType.LOG,
                    raw_ref=f"{source_name}:{lineno}",
                )
            if service and not event.service:
                event.service = str(service)
            if host and not event.host:
                event.host = str(host)
            if environment and not event.environment:
                event.environment = str(environment)
            event.event_id = event.fingerprint()
            last_ts = event.timestamp
            result.events.append(event)
        return result

    def _from_json(self, obj: dict[str, Any], source: str, lineno: int) -> CanonicalEvent | None:
        ts = parse_timestamp(_get(obj, _TS_KEYS))
        if ts is None:
            return None
        msg = _get(obj, _MSG_KEYS)
        sev_raw = _get(obj, _SEV_KEYS)
        sev = Severity.parse(sev_raw) if isinstance(sev_raw, str | int) else None
        message = str(msg) if msg is not None else json.dumps(obj)[:2000]
        exc = obj.get("exception") or obj.get("exc_info") or obj.get("stack_trace") or obj.get("error")
        if isinstance(exc, str) and exc:
            message = f"{message}\n{exc}"[:8000]
        known = set(
            _TS_KEYS + _MSG_KEYS + _SEV_KEYS + _SVC_KEYS + _TRACE_KEYS + _SPAN_KEYS + _REQ_KEYS + _HOST_KEYS
        )
        attrs = {k: v for k, v in obj.items() if k not in known and isinstance(v, str | int | float | bool)}
        status = obj.get("status") or obj.get("status_code") or obj.get("http.status_code")
        return CanonicalEvent(
            timestamp=ts,
            source=source,
            severity=sev,
            message=message,
            service=_str(_get(obj, _SVC_KEYS)),
            host=_str(_get(obj, _HOST_KEYS)),
            trace_id=_str(_get(obj, _TRACE_KEYS)),
            span_id=_str(_get(obj, _SPAN_KEYS)),
            request_id=_str(_get(obj, _REQ_KEYS)),
            error_code=_str(obj.get("error_code"))
            or (str(status) if isinstance(status, int) and status >= 500 else None)
            or (extract_error_code(message) if sev and sev >= Severity.ERROR else None),
            event_type=EventType.EXCEPTION if exc else (EventType.HTTP_REQUEST if status else EventType.LOG),
            attributes=attrs,
            raw_ref=f"{source}:{lineno}",
        )


_PREFIX = re.compile(
    r"^\s*(?:\[)?\d{2,4}[-/]\d{2}[-/]\d{2,4}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?(?:\])?\s*"
    r"(?:-\s*)?(?:\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|SEVERE|CRIT(?:ICAL)?|FATAL)\]?\s*[:-]?\s*)?",
    re.I,
)


def strip_prefix(line: str) -> str:
    """Remove a leading timestamp and level so templates reflect the message, not the clock."""
    out = _PREFIX.sub("", line, count=1)
    return out if out.strip() else line


def _str(v: Any) -> str | None:
    return None if v is None else str(v)
