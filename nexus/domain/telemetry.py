"""Canonical telemetry schema shared by every ingestion source.

Fields a source does not provide stay ``None``; adapters must never invent values.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Severity(IntEnum):
    TRACE = 0
    DEBUG = 10
    INFO = 20
    WARNING = 30
    ERROR = 40
    CRITICAL = 50

    @classmethod
    def parse(cls, value: str | int | None) -> Severity | None:
        if value is None:
            return None
        if isinstance(value, int):
            for member in sorted(cls, reverse=True):
                if value >= member:
                    return member
            return cls.TRACE
        text = value.strip().upper()
        aliases = {
            "WARN": "WARNING",
            "ERR": "ERROR",
            "FATAL": "CRITICAL",
            "CRIT": "CRITICAL",
            "SEVERE": "ERROR",
            "EMERG": "CRITICAL",
            "ALERT": "CRITICAL",
            "NOTICE": "INFO",
            "INFORMATION": "INFO",
            "FAILURE": "ERROR",
        }
        text = aliases.get(text, text)
        return cls.__members__.get(text)


class EventType(StrEnum):
    LOG = "log"
    EXCEPTION = "exception"
    HTTP_REQUEST = "http_request"
    NETWORK_CONNECTION = "network_connection"
    DNS = "dns"
    TLS = "tls"
    IDS_ALERT = "ids_alert"
    AUTH = "auth"
    NOTICE = "notice"
    SYSTEM = "system"


def utc(dt: datetime) -> datetime:
    """Normalise to timezone-aware UTC. Naive timestamps are assumed to already be UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class DatasetProvenance(BaseModel):
    dataset: str
    license: str | None = None
    url: str | None = None
    file: str | None = None
    line: int | None = None


class CanonicalEvent(BaseModel):
    event_id: str = ""
    timestamp: datetime
    source: str
    environment: str | None = None
    host: str | None = None
    service: str | None = None
    severity: Severity | None = None
    event_type: EventType = EventType.LOG
    message: str = ""
    template: str | None = None
    template_id: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    request_id: str | None = None
    error_code: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    community_id: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    raw_ref: str | None = None
    provenance: DatasetProvenance | None = None
    anomaly_label: bool | None = None

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return utc(v)

    def model_post_init(self, __context: Any) -> None:
        if not self.event_id:
            self.event_id = self.fingerprint()

    def fingerprint(self) -> str:
        payload = json.dumps(
            [
                self.timestamp.isoformat(),
                self.source,
                self.host,
                self.service,
                self.message,
                self.trace_id,
                self.span_id,
                self.src_ip,
                self.dst_ip,
                self.src_port,
                self.dst_port,
                self.raw_ref,
            ],
            default=str,
        )
        return "evt_" + hashlib.sha256(payload.encode()).hexdigest()[:24]


class MetricPoint(BaseModel):
    name: str
    timestamp: datetime
    value: float
    service: str | None = None
    host: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return utc(v)


class SpanStatus(StrEnum):
    OK = "ok"
    ERROR = "error"
    UNSET = "unset"


class Span(BaseModel):
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    service: str
    name: str
    start: datetime
    end: datetime
    status: SpanStatus = SpanStatus.UNSET
    status_message: str | None = None
    peer_service: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("start", "end")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return utc(v)

    @property
    def duration_ms(self) -> float:
        return (self.end - self.start).total_seconds() * 1000.0


class ChangeKind(StrEnum):
    DEPLOYMENT = "deployment"
    CONFIG = "config"
    FEATURE_FLAG = "feature_flag"
    INFRASTRUCTURE = "infrastructure"
    COMMIT = "commit"
    REMEDIATION = "remediation"


class ChangeEvent(BaseModel):
    change_id: str
    timestamp: datetime
    kind: ChangeKind
    service: str | None = None
    description: str
    version: str | None = None
    previous_version: str | None = None
    author: str | None = None
    commit_sha: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return utc(v)


class QuarantinedRecord(BaseModel):
    source: str
    reason: str
    raw: str
    line: int | None = None
