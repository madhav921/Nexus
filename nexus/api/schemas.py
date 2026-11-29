"""Typed request/response schemas for the REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field

T = TypeVar("T")


class PageOut(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    organisation: str = Field(min_length=2, max_length=200)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=200)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserOut(BaseModel):
    user_id: str
    tenant_id: str
    role: str
    email: str


class UserCreateIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    role: Literal["admin", "user", "viewer"] = "user"


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=10000)
    window_start: datetime
    window_end: datetime
    services: list[str] = Field(default_factory=list, max_length=50)
    environment: str | None = Field(default=None, max_length=50)
    investigate: bool = True


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    title: str
    description: str
    severity: str | None
    status: str
    category: str | None
    domain: str | None
    window_start: datetime
    window_end: datetime
    services: list[str]
    environment: str | None
    created_at: datetime
    updated_at: datetime
    has_report: bool = False


class InvestigationIn(BaseModel):
    incident_id: str = Field(min_length=8, max_length=32)
    idempotency_key: str | None = Field(default=None, max_length=100, pattern=r"^[A-Za-z0-9._:-]+$")


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    incident_id: str
    status: str
    stage: str | None
    mode: str
    error: str | None
    tool_calls: int
    tokens_used: int
    cost_usd: float
    attempts: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    result: dict[str, Any] | None = None


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    evidence_id: str
    signal: str
    kind: str
    agent: str
    summary: str
    service: str | None
    timestamp: datetime | None
    tags: list[str]
    references: list[str]
    data: dict[str, Any]
    score: float


class RemediationProposeIn(BaseModel):
    incident_id: str = Field(min_length=8, max_length=32)
    hypothesis_id: str | None = Field(default=None, max_length=200)


class DecisionIn(BaseModel):
    reason: str = Field(default="", max_length=1000)


class RemediationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    incident_id: str
    investigation_id: str | None
    action_type: str
    target: str
    description: str
    risk: str
    preconditions: list[str]
    expected_result: str
    parameters: dict[str, Any]
    approval_status: str
    execution_status: str
    execution_output: str | None
    decided_by: str | None
    decided_at: datetime | None
    created_at: datetime


class DocumentIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    text: str = Field(min_length=10, max_length=500_000)
    doc_type: Literal["runbook", "postmortem", "doc"] = "runbook"
    source: str = Field(default="api", max_length=300)
    services: list[str] = Field(default_factory=list, max_length=50)
    tags: list[str] = Field(default_factory=list, max_length=50)
    visibility: Literal["tenant", "admin"] = "tenant"


class HistoricalImportIn(BaseModel):
    incidents: list[dict[str, Any]] = Field(max_length=2000)


class EvaluationIn(BaseModel):
    tiers: list[Literal["standard", "hard", "control"]] = Field(default_factory=lambda: ["standard", "hard", "control"])
    approaches: list[Literal["direct_log", "rag", "nexus"]] = Field(default_factory=lambda: ["direct_log", "rag", "nexus"])
    limit: int | None = Field(default=None, ge=1, le=500)


class EvaluationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    status: str
    config: dict[str, Any]
    results: dict[str, Any] | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None


class IngestLinesIn(BaseModel):
    source: str = Field(max_length=50)
    lines: list[str] = Field(max_length=50_000)
    options: dict[str, str | int | bool] = Field(default_factory=dict)


class DemoIn(BaseModel):
    scenario: str = Field(default="database_connection_exhaustion", max_length=120)
    investigate: bool = True
