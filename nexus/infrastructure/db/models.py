"""SQLAlchemy ORM models. Every tenant-owned table carries ``tenant_id`` and is always filtered by it."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from nexus.infrastructure.db.types import EmbeddingVector, JSONType


def new_id() -> str:
    return uuid.uuid4().hex


def utcnow() -> datetime:
    return datetime.now(UTC)


class TZDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend (SQLite stores naive values)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(UTC)
            if dialect.name == "sqlite":
                value = value.replace(tzinfo=None)
        return value

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSONType, list[Any]: JSONType, datetime: TZDateTime()}


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None] = mapped_column(default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_tenant_created", "tenant_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str | None] = mapped_column(String(10), default=None)
    status: Mapped[str] = mapped_column(String(30), default="open", index=True)
    category: Mapped[str | None] = mapped_column(String(50), default=None)
    domain: Mapped[str | None] = mapped_column(String(20), default=None)
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    services: Mapped[list[Any]] = mapped_column(default=list)
    environment: Mapped[str | None] = mapped_column(String(50), default=None)
    report: Mapped[dict[str, Any] | None] = mapped_column(default=None)
    simulation: Mapped[dict[str, Any] | None] = mapped_column(default=None)  # demo-environment binding
    created_by: Mapped[str | None] = mapped_column(String(32), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (UniqueConstraint("tenant_id", "idempotency_key", name="uq_investigation_idem"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    mode: Mapped[str] = mapped_column(String(30), default="deterministic")
    idempotency_key: Mapped[str | None] = mapped_column(String(100), default=None)
    stage: Mapped[str | None] = mapped_column(String(50), default=None)
    result: Mapped[dict[str, Any] | None] = mapped_column(default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str | None] = mapped_column(String(32), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)


class InvestigationEvent(Base):
    __tablename__ = "investigation_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    stage: Mapped[str] = mapped_column(String(50))
    message: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)


class EvidenceRecord(Base):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("investigation_id", "evidence_id", name="uq_evidence"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    evidence_id: Mapped[str] = mapped_column(String(40), index=True)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    signal: Mapped[str] = mapped_column(String(20))
    kind: Mapped[str] = mapped_column(String(30))
    agent: Mapped[str] = mapped_column(String(50))
    summary: Mapped[str] = mapped_column(Text)
    service: Mapped[str | None] = mapped_column(String(200), default=None)
    timestamp: Mapped[datetime | None] = mapped_column(default=None)
    tags: Mapped[list[Any]] = mapped_column(default=list)
    references: Mapped[list[Any]] = mapped_column(default=list)
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    score: Mapped[float] = mapped_column(Float, default=0.0)


class RemediationActionRecord(Base):
    __tablename__ = "remediation_actions"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    investigation_id: Mapped[str | None] = mapped_column(String(32), default=None, index=True)
    action_type: Mapped[str] = mapped_column(String(50))
    target: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    risk: Mapped[str] = mapped_column(String(10))
    preconditions: Mapped[list[Any]] = mapped_column(default=list)
    expected_result: Mapped[str] = mapped_column(Text)
    parameters: Mapped[dict[str, Any]] = mapped_column(default=dict)
    approval_status: Mapped[str] = mapped_column(String(20), default="pending")
    execution_status: Mapped[str] = mapped_column(String(20), default="not_started")
    execution_output: Mapped[str | None] = mapped_column(Text, default=None)
    decided_by: Mapped[str | None] = mapped_column(String(32), default=None)
    decided_at: Mapped[datetime | None] = mapped_column(default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str | None] = mapped_column(String(32), index=True)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource: Mapped[str | None] = mapped_column(String(200), default=None)
    outcome: Mapped[str] = mapped_column(String(20), default="success")
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


# ---------------------------------------------------------------- telemetry (SQL backend)


class TelemetryEventRecord(Base):
    __tablename__ = "telemetry_events"
    __table_args__ = (
        Index("ix_tel_tenant_ts", "tenant_id", "timestamp"),
        Index("ix_tel_tenant_service_ts", "tenant_id", "service", "timestamp"),
        Index("ix_tel_trace", "tenant_id", "trace_id"),
        Index("ix_tel_community", "tenant_id", "community_id"),
    )
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    timestamp: Mapped[datetime]
    source: Mapped[str] = mapped_column(String(50))
    environment: Mapped[str | None] = mapped_column(String(50), default=None)
    host: Mapped[str | None] = mapped_column(String(200), default=None)
    service: Mapped[str | None] = mapped_column(String(200), default=None)
    severity: Mapped[int | None] = mapped_column(Integer, default=None)
    event_type: Mapped[str] = mapped_column(String(30))
    message: Mapped[str] = mapped_column(Text)
    template: Mapped[str | None] = mapped_column(Text, default=None)
    template_id: Mapped[str | None] = mapped_column(String(40), default=None)
    trace_id: Mapped[str | None] = mapped_column(String(64), default=None)
    span_id: Mapped[str | None] = mapped_column(String(32), default=None)
    request_id: Mapped[str | None] = mapped_column(String(100), default=None)
    error_code: Mapped[str | None] = mapped_column(String(100), default=None)
    src_ip: Mapped[str | None] = mapped_column(String(45), default=None)
    dst_ip: Mapped[str | None] = mapped_column(String(45), default=None)
    src_port: Mapped[int | None] = mapped_column(Integer, default=None)
    dst_port: Mapped[int | None] = mapped_column(Integer, default=None)
    community_id: Mapped[str | None] = mapped_column(String(64), default=None)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    raw_ref: Mapped[str | None] = mapped_column(String(300), default=None)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(default=None)
    anomaly_label: Mapped[bool | None] = mapped_column(Boolean, default=None)


class MetricPointRecord(Base):
    __tablename__ = "metric_points"
    __table_args__ = (Index("ix_metric_lookup", "tenant_id", "name", "service", "timestamp"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(200))
    service: Mapped[str | None] = mapped_column(String(200), default=None)
    host: Mapped[str | None] = mapped_column(String(200), default=None)
    timestamp: Mapped[datetime]
    value: Mapped[float] = mapped_column(Float)
    labels: Mapped[dict[str, Any]] = mapped_column(default=dict)


class SpanRecord(Base):
    __tablename__ = "spans"
    __table_args__ = (
        Index("ix_span_trace", "tenant_id", "trace_id"),
        Index("ix_span_service_start", "tenant_id", "service", "start"),
    )
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    span_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    trace_id: Mapped[str] = mapped_column(String(64))
    parent_span_id: Mapped[str | None] = mapped_column(String(32), default=None)
    service: Mapped[str] = mapped_column(String(200))
    name: Mapped[str] = mapped_column(String(300))
    start: Mapped[datetime]
    end: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(10))
    status_message: Mapped[str | None] = mapped_column(Text, default=None)
    peer_service: Mapped[str | None] = mapped_column(String(200), default=None)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class ChangeEventRecord(Base):
    __tablename__ = "change_events"
    __table_args__ = (Index("ix_change_tenant_ts", "tenant_id", "timestamp"),)
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    change_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    timestamp: Mapped[datetime]
    kind: Mapped[str] = mapped_column(String(30))
    service: Mapped[str | None] = mapped_column(String(200), default=None)
    description: Mapped[str] = mapped_column(Text)
    version: Mapped[str | None] = mapped_column(String(100), default=None)
    previous_version: Mapped[str | None] = mapped_column(String(100), default=None)
    author: Mapped[str | None] = mapped_column(String(200), default=None)
    commit_sha: Mapped[str | None] = mapped_column(String(64), default=None)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class QuarantineRecord(Base):
    __tablename__ = "quarantine"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(50))
    reason: Mapped[str] = mapped_column(Text)
    raw: Mapped[str] = mapped_column(Text)
    line: Mapped[int | None] = mapped_column(Integer, default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class TopologyEdge(Base):
    """PostgreSQL-backed causal/topology graph (DEPENDS_ON, COMMUNICATES_WITH, ...)."""

    __tablename__ = "topology_edges"
    __table_args__ = (
        UniqueConstraint("tenant_id", "source_node", "relation", "target_node", name="uq_edge"),
        Index("ix_edge_source", "tenant_id", "source_node"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32))
    source_node: Mapped[str] = mapped_column(String(300))
    source_type: Mapped[str] = mapped_column(String(30))
    relation: Mapped[str] = mapped_column(String(30))
    target_node: Mapped[str] = mapped_column(String(300))
    target_type: Mapped[str] = mapped_column(String(30))
    weight: Mapped[float] = mapped_column(Float, default=1.0)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


# ---------------------------------------------------------------- knowledge / RAG


class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"
    __table_args__ = (UniqueConstraint("tenant_id", "checksum", name="uq_doc_checksum"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(300))
    doc_type: Mapped[str] = mapped_column(String(30))  # runbook | postmortem | doc
    source: Mapped[str] = mapped_column(String(300))
    checksum: Mapped[str] = mapped_column(String(64))
    services: Mapped[list[Any]] = mapped_column(default=list)
    tags: Mapped[list[Any]] = mapped_column(default=list)
    visibility: Mapped[str] = mapped_column(String(20), default="tenant")  # tenant | admin
    created_by: Mapped[str | None] = mapped_column(String(32), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    document_id: Mapped[str] = mapped_column(
        ForeignKey("knowledge_documents.id", ondelete="CASCADE"), index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    chunk_index: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    embedding: Mapped[list[float] | None] = mapped_column(EmbeddingVector(), default=None)
    embedding_model: Mapped[str] = mapped_column(String(100))


class HistoricalIncident(Base):
    __tablename__ = "historical_incidents"
    __table_args__ = (UniqueConstraint("tenant_id", "ref", name="uq_hist_ref"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    ref: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(300))
    summary: Mapped[str] = mapped_column(Text)
    services: Mapped[list[Any]] = mapped_column(default=list)
    root_cause_category: Mapped[str | None] = mapped_column(String(50), default=None)
    root_cause: Mapped[str | None] = mapped_column(Text, default=None)
    resolution: Mapped[str | None] = mapped_column(Text, default=None)
    signatures: Mapped[list[Any]] = mapped_column(default=list)
    occurred_at: Mapped[datetime | None] = mapped_column(default=None)
    source: Mapped[str] = mapped_column(String(100), default="import")
    embedding: Mapped[list[float] | None] = mapped_column(EmbeddingVector(), default=None)
    embedding_model: Mapped[str] = mapped_column(String(100), default="")


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    results: Mapped[dict[str, Any] | None] = mapped_column(default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
