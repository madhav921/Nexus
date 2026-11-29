from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import StreamingResponse

from nexus.api.deps import PageDep, PrincipalDep, ServicesDep
from nexus.api.schemas import (
    DemoIn,
    EvidenceOut,
    IncidentIn,
    IncidentOut,
    InvestigationIn,
    InvestigationOut,
    PageOut,
)
from nexus.application.errors import NotFoundError
from nexus.infrastructure.db.models import Incident

router = APIRouter(prefix="/api/v1", tags=["incidents"])


def _inc(i: Incident) -> IncidentOut:
    out = IncidentOut.model_validate(i)
    out.has_report = i.report is not None
    return out


@router.post("/incidents", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_incident(body: IncidentIn, p: PrincipalDep, services: ServicesDep) -> IncidentOut:
    inc = await services.incidents.create(
        p, body.title, body.description, body.window_start, body.window_end, body.services, body.environment
    )
    if body.investigate and p.role != "viewer":
        inv, _ = await services.investigations.create(p, inc.id, None)
        await services.runner.run_investigation(inv.id)
    return _inc(inc)


@router.post("/incidents/demo", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_demo_incident(body: DemoIn, p: PrincipalDep, services: ServicesDep) -> IncidentOut:
    """Generate simulated telemetry for a scenario (fault-injection environment) and open an incident for it."""
    inc = await services.incidents.create_demo(p, body.scenario)
    if body.investigate and p.role != "viewer":
        inv, _ = await services.investigations.create(p, inc.id, None)
        await services.runner.run_investigation(inv.id)
    return _inc(inc)


@router.get("/incidents", response_model=PageOut[IncidentOut])
async def list_incidents(
    p: PrincipalDep,
    services: ServicesDep,
    page: PageDep,
    status_: str | None = Query(None, alias="status", max_length=30),
    severity: str | None = Query(None, max_length=10),
    q: str | None = Query(None, max_length=200),
) -> PageOut[IncidentOut]:
    rows, total = await services.incidents.list_incidents(p, page.limit, page.offset, status_, severity, q)
    return PageOut(items=[_inc(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/incidents/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: str, p: PrincipalDep, services: ServicesDep) -> IncidentOut:
    return _inc(await services.incidents.get(p, incident_id))


@router.get("/incidents/{incident_id}/report")
async def get_report(incident_id: str, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    inc = await services.incidents.get(p, incident_id)
    if not inc.report:
        raise NotFoundError("no report yet — the investigation has not completed")
    report = dict(inc.report)
    live = {a.id: a for a in await services.remediation.list_actions(p, None, 500) if a.incident_id == inc.id}
    if report.get("remediation"):
        for action in report["remediation"].get("actions", []):
            rec = live.get(action["action_id"])
            if rec is not None:  # approvals/executions happen after the report snapshot was written
                action["approval_status"], action["execution_status"] = (
                    rec.approval_status,
                    rec.execution_status,
                )
                action["execution_output"] = rec.execution_output
    return report


@router.get("/incidents/{incident_id}/timeline")
async def get_timeline(incident_id: str, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    inc = await services.incidents.get(p, incident_id)
    report = inc.report or {}
    return {"incident_id": inc.id, "onset": report.get("onset"), "timeline": report.get("timeline", [])}


@router.get("/incidents/{incident_id}/evidence", response_model=PageOut[EvidenceOut])
async def get_evidence(
    incident_id: str,
    p: PrincipalDep,
    services: ServicesDep,
    page: PageDep,
    signal: str | None = Query(None, max_length=20),
) -> PageOut[EvidenceOut]:
    rows, total = await services.incidents.evidence(p, incident_id, signal, page.limit, page.offset)
    return PageOut(
        items=[EvidenceOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset
    )


@router.get("/incidents/{incident_id}/investigations", response_model=list[InvestigationOut])
async def incident_investigations(
    incident_id: str, p: PrincipalDep, services: ServicesDep
) -> list[InvestigationOut]:
    rows = await services.investigations.for_incident(p, incident_id)
    return [InvestigationOut.model_validate(r) for r in rows]


@router.get("/topology")
async def topology(start: datetime, end: datetime, p: PrincipalDep, services: ServicesDep) -> dict[str, Any]:
    """Service dependency graph (declared + observed in traces) for a window."""
    from nexus.tools.registry import ToolBudget, ToolContext

    engine = services.container.engine
    rt = engine.runtime(p.tenant_id, p.user_id, p.role, "topology-ui")
    ctx = ToolContext(
        tenant_id=p.tenant_id, actor=p.user_id, role=p.role, deps=rt.tool_ctx.deps, budget=ToolBudget(1)
    )
    out = await engine.tools.call("get_service_topology", {"start": start, "end": end}, ctx)
    return out.model_dump(mode="json")


inv_router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@inv_router.post("", response_model=InvestigationOut, status_code=status.HTTP_202_ACCEPTED)
async def start_investigation(
    body: InvestigationIn, p: PrincipalDep, services: ServicesDep
) -> InvestigationOut:
    inv, created = await services.investigations.create(p, body.incident_id, body.idempotency_key)
    if created:
        await services.runner.run_investigation(inv.id)
    return InvestigationOut.model_validate(inv)


@inv_router.get("/{investigation_id}", response_model=InvestigationOut)
async def get_investigation(
    investigation_id: str, p: PrincipalDep, services: ServicesDep
) -> InvestigationOut:
    return InvestigationOut.model_validate(await services.investigations.get(p, investigation_id))


@inv_router.post("/{investigation_id}/cancel", response_model=InvestigationOut)
async def cancel_investigation(
    investigation_id: str, p: PrincipalDep, services: ServicesDep
) -> InvestigationOut:
    return InvestigationOut.model_validate(await services.investigations.cancel(p, investigation_id))


@inv_router.post(
    "/{investigation_id}/resume", response_model=InvestigationOut, status_code=status.HTTP_202_ACCEPTED
)
async def resume_investigation(
    investigation_id: str, p: PrincipalDep, services: ServicesDep
) -> InvestigationOut:
    """Resume from the last checkpoint (after a crash) or continue past approval with the recorded decisions."""
    inv = await services.investigations.get(p, investigation_id)
    if p.role == "viewer":
        from nexus.application.errors import ForbiddenError

        raise ForbiddenError("viewers cannot resume investigations")
    decisions = await services.remediation.decisions(inv.id) if inv.status == "awaiting_approval" else None
    await services.runner.resume_investigation(inv.id, decisions)
    return InvestigationOut.model_validate(inv)


@inv_router.get("/{investigation_id}/events")
async def investigation_events(
    investigation_id: str,
    request: Request,
    p: PrincipalDep,
    services: ServicesDep,
    after: int = Query(0, ge=0),
) -> StreamingResponse:
    """Server-sent events stream of investigation progress."""
    await services.investigations.get(p, investigation_id)

    async def stream() -> AsyncIterator[bytes]:
        last = after
        idle = 0
        while idle < 600:
            if await request.is_disconnected():
                return
            events = await services.investigations.events(p, investigation_id, last)
            for e in events:
                last = e.id
                yield f"id: {e.id}\nevent: progress\ndata: {json.dumps({'stage': e.stage, 'message': e.message, 'at': e.created_at.isoformat()})}\n\n".encode()
            inv = await services.investigations.get(p, investigation_id)
            if inv.status in ("completed", "failed", "cancelled", "awaiting_approval") and not events:
                yield f"event: status\ndata: {json.dumps({'status': inv.status})}\n\n".encode()
                return
            idle = 0 if events else idle + 1
            await asyncio.sleep(1)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"cache-control": "no-cache"})
