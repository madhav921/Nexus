"""Remediation, integrations, knowledge, evaluation and ingestion endpoints."""

from __future__ import annotations

import io
import re
from datetime import datetime
from typing import Any

from fastapi import APIRouter, File, Form, UploadFile, status

from nexus.api.deps import AdminDep, PrincipalDep, ServicesDep
from nexus.api.schemas import (
    DecisionIn,
    DocumentIn,
    EvaluationIn,
    EvaluationOut,
    HistoricalImportIn,
    IngestLinesIn,
    RemediationOut,
    RemediationProposeIn,
)
from nexus.application.errors import ForbiddenError, ServiceUnavailable, ValidationFailed
from nexus.ingestion.opentelemetry import OpenTelemetrySource
from nexus.knowledge.base import HistoricalIncidentIn

router = APIRouter(prefix="/api/v1")

# ---------------------------------------------------------------- remediation


@router.post(
    "/remediations",
    response_model=list[RemediationOut],
    status_code=status.HTTP_201_CREATED,
    tags=["remediation"],
)
async def propose_remediation(
    body: RemediationProposeIn, p: PrincipalDep, services: ServicesDep
) -> list[RemediationOut]:
    rows = await services.remediation.propose(p, body.incident_id, body.hypothesis_id)
    return [RemediationOut.model_validate(r) for r in rows]


@router.get("/remediations", response_model=list[RemediationOut], tags=["remediation"])
async def list_remediations(
    p: PrincipalDep, services: ServicesDep, status: str | None = None, limit: int = 100
) -> list[RemediationOut]:
    if status not in (None, "pending", "approved", "rejected") or not 1 <= limit <= 500:
        raise ValidationFailed("invalid status or limit")
    return [
        RemediationOut.model_validate(r) for r in await services.remediation.list_actions(p, status, limit)
    ]


@router.get("/remediations/{action_id}", response_model=RemediationOut, tags=["remediation"])
async def get_remediation(action_id: str, p: PrincipalDep, services: ServicesDep) -> RemediationOut:
    return RemediationOut.model_validate(await services.remediation.get(p, action_id))


async def _decide(action_id: str, approve: bool, body: DecisionIn, p: Any, services: Any) -> RemediationOut:
    row, resume_id = await services.remediation.decide(p, action_id, approve, body.reason)
    if resume_id:
        await services.runner.resume_investigation(resume_id, await services.remediation.decisions(resume_id))
    return RemediationOut.model_validate(row)


@router.post("/remediations/{action_id}/approve", response_model=RemediationOut, tags=["remediation"])
async def approve_remediation(
    action_id: str, body: DecisionIn, p: AdminDep, services: ServicesDep
) -> RemediationOut:
    return await _decide(action_id, True, body, p, services)


@router.post("/remediations/{action_id}/reject", response_model=RemediationOut, tags=["remediation"])
async def reject_remediation(
    action_id: str, body: DecisionIn, p: AdminDep, services: ServicesDep
) -> RemediationOut:
    return await _decide(action_id, False, body, p, services)


# ---------------------------------------------------------------- integrations


@router.get("/integrations", tags=["integrations"])
async def list_integrations(p: PrincipalDep, services: ServicesDep) -> list[dict[str, Any]]:
    return services.integrations.list_integrations()


@router.get("/integrations/health", tags=["integrations"])
async def integrations_health(p: PrincipalDep, services: ServicesDep) -> list[dict[str, Any]]:
    return await services.integrations.health()


@router.post("/integrations/test", tags=["integrations"])
async def test_integration(
    p: AdminDep, services: ServicesDep, name: str = Form(..., max_length=50)
) -> dict[str, Any]:
    return await services.integrations.test(name)


@router.get("/tools", tags=["integrations"])
async def list_tools(p: PrincipalDep, services: ServicesDep) -> list[dict[str, Any]]:
    """Typed diagnostic tools available to agents (and exposed through the MCP server)."""
    return services.container.engine.tools.definitions()


@router.get("/network/findings", tags=["network"])
async def network_findings(
    start: datetime, end: datetime, p: PrincipalDep, services: ServicesDep
) -> dict[str, Any]:
    """Run the Zeek + Suricata analysers over a window (same typed tools the agents use, audited)."""
    from nexus.tools.registry import ToolBudget, ToolContext, ToolError

    engine = services.container.engine
    rt = engine.runtime(p.tenant_id, p.user_id, p.role, "network-ui")
    ctx = ToolContext(
        tenant_id=p.tenant_id, actor=p.user_id, role=p.role, deps=rt.tool_ctx.deps, budget=ToolBudget(4)
    )
    out: dict[str, Any] = {}
    for tool in ("query_zeek_events", "query_suricata_alerts"):
        try:
            res = await engine.tools.call(tool, {"start": start, "end": end, "limit": 20000}, ctx)
            out[tool] = res.model_dump(mode="json")
        except ToolError as exc:
            if exc.code in ("error", "timeout"):
                raise ServiceUnavailable(f"{exc} — retry shortly") from exc
            raise ValidationFailed(str(exc)) from exc
    return out


# ---------------------------------------------------------------- knowledge


@router.post("/knowledge/documents", status_code=status.HTTP_201_CREATED, tags=["knowledge"])
async def add_document(body: DocumentIn, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    doc_id, created = await services.knowledge.add_document(
        p, body.title, body.text, body.doc_type, body.source, body.services, body.tags, body.visibility
    )
    return {"id": doc_id, "created": created}


@router.get("/knowledge/documents", tags=["knowledge"])
async def list_documents(p: PrincipalDep, services: ServicesDep) -> list[dict[str, Any]]:
    return await services.knowledge.list_documents(p)


@router.post("/knowledge/incidents/import", tags=["knowledge"])
async def import_incidents(
    body: HistoricalImportIn, p: PrincipalDep, services: ServicesDep
) -> dict[str, int]:
    try:
        items = [HistoricalIncidentIn.model_validate(i) for i in body.incidents]
    except ValueError as exc:
        raise ValidationFailed(str(exc)[:500]) from exc
    return {"imported": await services.knowledge.import_incidents(p, items)}


@router.get("/knowledge/search", tags=["knowledge"])
async def search_knowledge(q: str, p: PrincipalDep, services: ServicesDep, k: int = 5) -> dict[str, Any]:
    if not 2 <= len(q) <= 2000 or not 1 <= k <= 20:
        raise ValidationFailed("q must be 2-2000 chars and k 1-20")
    return await services.knowledge.search(p, q, k)


@router.post("/knowledge/seed", tags=["knowledge"])
async def seed_knowledge(p: AdminDep, services: ServicesDep) -> dict[str, int]:
    """Load the bundled sample runbooks and synthetic historical incidents into this tenant."""
    return await services.knowledge.seed(p)


# ---------------------------------------------------------------- evaluation


@router.post(
    "/evaluations/run",
    response_model=EvaluationOut,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["evaluation"],
)
async def run_evaluation(body: EvaluationIn, p: AdminDep, services: ServicesDep) -> EvaluationOut:
    run = await services.evaluations.create(p, body.model_dump())
    await services.runner.run_evaluation(run.id)
    return EvaluationOut.model_validate(run)


@router.get("/evaluations", response_model=list[EvaluationOut], tags=["evaluation"])
async def list_evaluations(p: PrincipalDep, services: ServicesDep) -> list[EvaluationOut]:
    return [EvaluationOut.model_validate(r) for r in await services.evaluations.list_runs(p)]


@router.get("/evaluations/{evaluation_id}", response_model=EvaluationOut, tags=["evaluation"])
async def get_evaluation(evaluation_id: str, p: PrincipalDep, services: ServicesDep) -> EvaluationOut:
    return EvaluationOut.model_validate(await services.evaluations.get(p, evaluation_id))


# ---------------------------------------------------------------- ingestion

ALLOWED_UPLOAD = re.compile(r"^[\w .()-]{1,200}\.(log|txt|json|jsonl|ndjson|csv|tsv)$", re.I)


@router.post("/ingest/lines", tags=["ingestion"])
async def ingest_lines(body: IngestLinesIn, p: PrincipalDep, services: ServicesDep) -> dict[str, int]:
    return await services.ingest.ingest_lines(p, body.source, body.lines, dict(body.options))


@router.post("/ingest/upload", tags=["ingestion"])
async def ingest_upload(
    p: PrincipalDep,
    services: ServicesDep,
    file: UploadFile = File(...),
    source: str = Form("generic", max_length=50),
    service: str | None = Form(None, max_length=200),
    dataset: str | None = Form(None, max_length=30),
) -> dict[str, Any]:
    """Upload a log/telemetry file. File names are validated; content is parsed in memory, never written by name."""
    if p.role == "viewer":
        raise ForbiddenError("viewers cannot ingest data")
    name = (file.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if not ALLOWED_UPLOAD.match(name):
        raise ValidationFailed(
            "unsupported file name/type; allowed: .log .txt .json .jsonl .ndjson .csv .tsv"
        )
    limit = services.container.settings.max_upload_bytes
    raw = await file.read(limit + 1)
    if len(raw) > limit:
        raise ValidationFailed(f"file exceeds {limit} bytes")
    if b"\x00" in raw[:8192]:
        raise ValidationFailed("binary content is not accepted")
    text = raw.decode("utf-8", errors="replace")
    opts: dict[str, Any] = {"file_name": name, "source_name": f"upload:{name}"}
    if service:
        opts["service"] = service
    if dataset:
        opts["dataset"] = dataset
    counts = await services.ingest.ingest_lines(p, source, io.StringIO(text).read().splitlines(), opts)
    return {"file": name, **counts}


@router.post("/ingest/otlp/{signal}", tags=["ingestion"])
async def ingest_otlp(
    signal: str, payload: dict[str, Any], p: PrincipalDep, services: ServicesDep
) -> dict[str, int]:
    """OTLP/JSON receiver (logs, traces, metrics) so any OTel collector/app can export straight to Nexus."""
    if signal not in ("logs", "traces", "metrics"):
        raise ValidationFailed("signal must be logs, traces or metrics")
    if p.role == "viewer":
        raise ForbiddenError("viewers cannot ingest data")
    result = OpenTelemetrySource().parse_payload(payload)
    return await services.ingest.write(p.tenant_id, result)
