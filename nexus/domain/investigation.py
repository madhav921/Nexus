"""Structured investigation state models.

Every claim Nexus makes is tagged with a ``FindingKind`` so the UI and reports can separate
observed facts from derived correlations, AI-generated hypotheses and verified conclusions.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def now_utc() -> datetime:
    return datetime.now(UTC)


class Domain(StrEnum):
    RELIABILITY = "reliability"
    SECURITY = "security"


class IncidentCategory(StrEnum):
    DB_CONNECTION_EXHAUSTION = "db_connection_exhaustion"
    DEPLOYMENT_REGRESSION = "deployment_regression"
    SERVICE_CRASH = "service_crash"
    DEPENDENCY_TIMEOUT = "dependency_timeout"
    MEMORY_LEAK = "memory_leak"
    CPU_SATURATION = "cpu_saturation"
    CACHE_FAILURE = "cache_failure"
    QUEUE_CONSUMER_LAG = "queue_consumer_lag"
    CONFIG_ERROR = "config_error"
    NETWORK_FAULT = "network_fault"  # the path between two services delays, drops or alters calls
    APPLICATION_ERROR = "application_error"  # a service fails although its dependencies answer normally
    SUSPICIOUS_DNS = "suspicious_dns"
    PORT_SCAN = "port_scan"
    BRUTE_FORCE_AUTH = "brute_force_auth"
    IDS_ALERT = "ids_alert"
    LATERAL_MOVEMENT = "lateral_movement"
    C2_BEACONING = "c2_beaconing"
    TRAFFIC_FLOOD = "traffic_flood"
    UNKNOWN = "unknown"


SECURITY_CATEGORIES = {
    IncidentCategory.SUSPICIOUS_DNS,
    IncidentCategory.PORT_SCAN,
    IncidentCategory.BRUTE_FORCE_AUTH,
    IncidentCategory.IDS_ALERT,
    IncidentCategory.LATERAL_MOVEMENT,
    IncidentCategory.C2_BEACONING,
    IncidentCategory.TRAFFIC_FLOOD,
}


class IncidentSeverity(StrEnum):
    SEV1 = "sev1"
    SEV2 = "sev2"
    SEV3 = "sev3"
    SEV4 = "sev4"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    REMEDIATING = "remediating"
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    CLOSED = "closed"


class FindingKind(StrEnum):
    OBSERVED_FACT = "observed_fact"
    DERIVED_CORRELATION = "derived_correlation"
    AI_HYPOTHESIS = "ai_hypothesis"
    VERIFIED_CONCLUSION = "verified_conclusion"
    UNKNOWN = "unknown"


class EvidenceSignal(StrEnum):
    LOG = "log"
    METRIC = "metric"
    TRACE = "trace"
    CHANGE = "change"
    NETWORK = "network"
    HISTORICAL = "historical"
    TOPOLOGY = "topology"


class IncidentContext(BaseModel):
    incident_id: str
    tenant_id: str
    title: str
    description: str = ""
    reported_at: datetime = Field(default_factory=now_utc)
    window_start: datetime
    window_end: datetime
    services_hint: list[str] = Field(default_factory=list)
    hosts_hint: list[str] = Field(default_factory=list)
    domain_hint: Domain | None = None
    environment: str | None = None


class InvestigationPlan(BaseModel):
    category_guess: IncidentCategory = IncidentCategory.UNKNOWN
    domain: Domain = Domain.RELIABILITY
    severity: IncidentSeverity = IncidentSeverity.SEV3
    affected_services: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    window_start: datetime
    window_end: datetime
    baseline_start: datetime
    baseline_end: datetime
    agents: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)


class TelemetryEvidence(BaseModel):
    """A single piece of evidence pointing at real stored/retrieved telemetry."""

    evidence_id: str = ""
    signal: EvidenceSignal
    kind: FindingKind = FindingKind.OBSERVED_FACT
    agent: str
    summary: str
    service: str | None = None
    host: str | None = None
    timestamp: datetime | None = None
    tags: list[str] = Field(default_factory=list)  # machine-readable signal tags used by hypothesis rules
    references: list[str] = Field(default_factory=list)  # event ids, trace ids, metric selectors, change ids
    data: dict[str, Any] = Field(default_factory=dict)
    score: float = 0.0  # deterministic anomaly/strength score from the analysis that produced it
    key: str | None = Field(
        default=None, exclude=True
    )  # stable identity (re-investigation updates, not duplicates)

    def model_post_init(self, __context: Any) -> None:
        if not self.evidence_id:
            payload = json.dumps(
                [self.signal, self.agent, self.key]
                if self.key
                else [
                    self.signal,
                    self.agent,
                    self.summary,
                    self.service,
                    self.host,
                    sorted(self.references),
                ],
                default=str,
            )
            self.evidence_id = "ev_" + hashlib.sha256(payload.encode()).hexdigest()[:16]


class HypothesisStatus(StrEnum):
    PROPOSED = "proposed"
    SUPPORTED = "supported"
    WEAK = "weak"
    REJECTED = "rejected"
    NEEDS_EVIDENCE = "needs_evidence"
    VERIFIED = "verified"


class ConfidenceLevel(StrEnum):
    """Qualitative evidence strength. NOT a calibrated probability."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INSUFFICIENT = "insufficient"


class RootCauseHypothesis(BaseModel):
    hypothesis_id: str
    category: IncidentCategory
    component: str | None = None
    description: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.INSUFFICIENT
    support_score: float = 0.0  # heuristic evidence weight, uncalibrated
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    missing_evidence: list[str] = Field(default_factory=list)
    next_action: str | None = None
    kind: FindingKind = FindingKind.DERIVED_CORRELATION
    origin: str = "rules"  # rules | llm
    symptoms: list[str] = Field(default_factory=list)  # services judged to be downstream symptoms


class HypothesisEvaluation(BaseModel):
    hypothesis_id: str
    valid_supporting: list[str]
    valid_contradicting: list[str]
    dropped_references: list[str] = Field(default_factory=list)
    causal_precedence: bool | None = None  # did the candidate's signal onset precede symptom onset?
    upstream_of_symptoms: bool | None = None
    notes: list[str] = Field(default_factory=list)


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    NOT_REQUIRED = "not_required"
    EXPIRED = "expired"  # left undecided when the investigation resumed; never executed


class ExecutionStatus(StrEnum):
    NOT_STARTED = "not_started"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


class RemediationActionType(StrEnum):
    RESTART_SERVICE = "restart_service"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"
    RESTART_WORKER = "restart_worker"
    REVERT_CONFIG = "revert_config"
    INCREASE_DB_POOL = "increase_db_pool"
    SCALE_OUT = "scale_out"
    DEPENDENCY_HEALTH_CHECK = "dependency_health_check"
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    RESET_CREDENTIALS = "reset_credentials"


class RemediationAction(BaseModel):
    action_id: str
    action_type: RemediationActionType
    target: str
    description: str
    risk: RiskLevel
    preconditions: list[str] = Field(default_factory=list)
    expected_result: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    approval_status: ApprovalStatus = ApprovalStatus.PENDING
    execution_status: ExecutionStatus = ExecutionStatus.NOT_STARTED
    execution_output: str | None = None
    hypothesis_id: str | None = None
    runbook_refs: list[str] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    hypothesis_id: str | None
    actions: list[RemediationAction] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class VerificationOutcome(StrEnum):
    RECOVERED = "recovered"
    PARTIAL = "partial"
    NOT_RECOVERED = "not_recovered"
    INCONCLUSIVE = "inconclusive"


class VerificationResult(BaseModel):
    outcome: VerificationOutcome
    checks: list[dict[str, Any]] = Field(default_factory=list)
    summary: str
    checked_at: datetime = Field(default_factory=now_utc)


class TimelineEntry(BaseModel):
    timestamp: datetime
    label: str
    kind: FindingKind
    signal: EvidenceSignal
    service: str | None = None
    evidence_id: str | None = None


class SimilarIncident(BaseModel):
    incident_ref: str
    title: str
    root_cause_category: str | None = None
    resolution: str | None = None
    score: float
    source: str


class IncidentReport(BaseModel):
    incident_id: str
    title: str
    category: IncidentCategory
    domain: Domain
    severity: IncidentSeverity
    onset: datetime | None
    affected_services: list[str]
    symptom_services: list[str]
    summary: str
    top_hypothesis: RootCauseHypothesis | None
    hypotheses: list[RootCauseHypothesis]
    timeline: list[TimelineEntry]
    preceding_changes: list[str]
    similar_incidents: list[SimilarIncident]
    remediation: RemediationPlan | None
    verification: VerificationResult | None
    unknowns: list[str]
    caveats: list[str]
    mode: str  # deterministic | llm-assisted
    generated_at: datetime = Field(default_factory=now_utc)
