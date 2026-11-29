"""OpenTelemetry OTLP/JSON ingestion (logs, traces, metrics).

Accepts the payloads produced by the OTel Collector ``file`` exporter or sent to Nexus'
``/api/v1/ingest/otlp/*`` endpoints. Works for any OTel-instrumented application
(Astronomy Shop is just one producer).
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from nexus.domain.telemetry import CanonicalEvent, EventType, MetricPoint, QuarantinedRecord, Severity
from nexus.infrastructure.telemetry.live_stores import _otlp_attr, _otlp_id, otlp_to_spans
from nexus.ingestion.base import IngestionSource, IngestResult


def _any_value(v: dict[str, Any] | None) -> Any:
    if not v:
        return None
    if "kvlistValue" in v:
        return {kv["key"]: _any_value(kv.get("value")) for kv in v["kvlistValue"].get("values", [])}
    if "arrayValue" in v:
        return [_any_value(x) for x in v["arrayValue"].get("values", [])]
    return next(iter(v.values()))


def _attrs(attrs: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {a["key"]: _any_value(a.get("value")) for a in attrs or [] if "key" in a}


def _ns(v: Any) -> datetime | None:
    if v in (None, "", "0", 0):
        return None
    return datetime.fromtimestamp(int(v) / 1e9, UTC)


def _otel_severity(number: Any) -> Severity | None:
    """Map OTel SeverityNumber (1-24) onto Nexus severities."""
    if not number:
        return None
    n = int(number)
    for upper, sev in (
        (4, Severity.TRACE),
        (8, Severity.DEBUG),
        (12, Severity.INFO),
        (16, Severity.WARNING),
        (20, Severity.ERROR),
    ):
        if n <= upper:
            return sev
    return Severity.CRITICAL


class OpenTelemetrySource(IngestionSource):
    name = "opentelemetry"
    description = "OTLP/JSON logs, traces and metrics from any OpenTelemetry-instrumented application"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        result = IngestResult()
        for lineno, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                result.quarantined.append(
                    QuarantinedRecord(source=self.name, reason=str(exc), raw=line[:2000], line=lineno)
                )
                continue
            result.extend(self.parse_payload(payload))
        return result

    def parse_payload(self, payload: dict[str, Any]) -> IngestResult:
        result = IngestResult()
        if "resourceLogs" in payload:
            result.events += self._logs(payload)
        if "resourceSpans" in payload or "batches" in payload:
            spans = otlp_to_spans(payload)
            result.spans += spans
            result.events += [
                CanonicalEvent(
                    timestamp=s.start,
                    source=self.name,
                    service=s.service,
                    severity=Severity.ERROR,
                    event_type=EventType.EXCEPTION,
                    message=f"span {s.name} failed: {s.status_message or ''}",
                    trace_id=s.trace_id,
                    span_id=s.span_id,
                    raw_ref=f"span:{s.trace_id}/{s.span_id}",
                )
                for s in spans
                if s.status.value == "error"
            ]
        if "resourceMetrics" in payload:
            result.metrics += self._metrics(payload)
        return result

    def _logs(self, payload: dict[str, Any]) -> list[CanonicalEvent]:
        events = []
        for rl in payload.get("resourceLogs", []):
            res = _attrs(rl.get("resource", {}).get("attributes"))
            for sl in rl.get("scopeLogs", []):
                for rec in sl.get("logRecords", []):
                    ts = _ns(rec.get("timeUnixNano")) or _ns(rec.get("observedTimeUnixNano"))
                    if ts is None:
                        continue
                    attrs = _attrs(rec.get("attributes"))
                    body = _any_value(rec.get("body"))
                    sev = Severity.parse(rec.get("severityText")) or _otel_severity(rec.get("severityNumber"))
                    exc_type = attrs.get("exception.type")
                    events.append(
                        CanonicalEvent(
                            timestamp=ts,
                            source=self.name,
                            service=res.get("service.name"),
                            host=res.get("host.name"),
                            environment=res.get("deployment.environment"),
                            severity=sev,
                            message=str(body if not isinstance(body, dict) else json.dumps(body))[:8000],
                            trace_id=_otlp_id(rec.get("traceId")),
                            span_id=_otlp_id(rec.get("spanId")),
                            error_code=str(exc_type) if exc_type else None,
                            event_type=EventType.EXCEPTION if exc_type else EventType.LOG,
                            attributes={
                                k: v for k, v in attrs.items() if isinstance(v, str | int | float | bool)
                            },
                        )
                    )
        return events

    def _metrics(self, payload: dict[str, Any]) -> list[MetricPoint]:
        points = []
        for rm in payload.get("resourceMetrics", []):
            service = _otlp_attr(rm.get("resource", {}).get("attributes", []), "service.name")
            for sm in rm.get("scopeMetrics", []):
                for metric in sm.get("metrics", []):
                    body = metric.get("gauge") or metric.get("sum") or {}
                    for dp in body.get("dataPoints", []):
                        ts = _ns(dp.get("timeUnixNano"))
                        val = dp.get("asDouble", dp.get("asInt"))
                        if ts is None or val is None:
                            continue
                        labels = {k: str(v) for k, v in _attrs(dp.get("attributes")).items()}
                        points.append(
                            MetricPoint(
                                name=metric["name"],
                                timestamp=ts,
                                value=float(val),
                                service=service,
                                labels=labels,
                            )
                        )
        return points
