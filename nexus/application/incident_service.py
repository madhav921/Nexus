"""Incidents, investigations (run / cancel / resume), remediation approvals and the demo environment."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select, update

from nexus.application.auth_service import Principal
from nexus.application.container import Container
from nexus.application.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RateLimited,
    ValidationFailed,
    public_error,
)
from nexus.domain.investigation import (
    ApprovalStatus,
    Domain,
    IncidentContext,
    RemediationAction,
    RemediationPlan,
    RootCauseHypothesis,
)
from nexus.infrastructure.db.models import (
    ChangeEventRecord,
    EvidenceRecord,
    Incident,
    Investigation,
    InvestigationEvent,
    MetricPointRecord,
    RemediationActionRecord,
    SpanRecord,
    TelemetryEventRecord,
)
from nexus.remediation.service import ActionExecutor, SimulationExecutor, plan_remediation
from nexus.simulation.generator import Simulator
from nexus.simulation.harness import write_result
from nexus.simulation.scenarios import get_scenario

log = logging.getLogger(__name__)
TERMINAL = {"completed", "failed", "cancelled"}


class IncidentService:
    def __init__(self, c: Container) -> None:
        self.c = c

    async def create(
        self,
        p: Principal,
        title: str,
        description: str,
        window_start: datetime,
        window_end: datetime,
        services: list[str],
        environment: str | None = None,
        simulation: dict[str, Any] | None = None,
    ) -> Incident:
        if window_end <= window_start:
            raise ValidationFailed("window_end must be after window_start")
        if window_end - window_start > timedelta(hours=72):
            raise ValidationFailed("incident window may not exceed 72h")
        async with self.c.db.session() as s:
            inc = Incident(
                tenant_id=p.tenant_id,
                title=title,
                description=description,
                window_start=window_start,
                window_end=window_end,
                services=services,
                environment=environment,
                created_by=p.user_id,
                simulation=simulation,
            )
            s.add(inc)
            await s.flush()
        await self.c.audit.record(p.tenant_id, p.email or p.user_id, "incident:create", inc.id, "success", {})
        return inc

    async def get(self, p: Principal, incident_id: str) -> Incident:
        async with self.c.db.session() as s:
            inc = (
                await s.execute(
                    select(Incident).where(Incident.id == incident_id, Incident.tenant_id == p.tenant_id)
                )
            ).scalar_one_or_none()
        if inc is None:
            raise NotFoundError("incident not found")
        return inc

    async def list_incidents(
        self, p: Principal, limit: int, offset: int, status: str | None, severity: str | None, q: str | None
    ) -> tuple[list[Incident], int]:
        conds = [Incident.tenant_id == p.tenant_id]
        if status:
            conds.append(Incident.status == status)
        if severity:
            conds.append(Incident.severity == severity)
        if q:
            like = f"%{q.replace('%', '').replace('_', '')}%"
            conds.append(or_(Incident.title.ilike(like), Incident.description.ilike(like)))
        async with self.c.db.session() as s:
            total = (await s.execute(select(func.count()).select_from(Incident).where(*conds))).scalar_one()
            rows = (
                (
                    await s.execute(
                        select(Incident)
                        .where(*conds)
                        .order_by(Incident.created_at.desc())
                        .limit(limit)
                        .offset(offset)
                    )
                )
                .scalars()
                .all()
            )
        return list(rows), int(total)

    async def evidence(
        self, p: Principal, incident_id: str, signal: str | None, limit: int, offset: int
    ) -> tuple[list[EvidenceRecord], int]:
        await self.get(p, incident_id)
        conds = [EvidenceRecord.tenant_id == p.tenant_id, EvidenceRecord.incident_id == incident_id]
        if signal:
            conds.append(EvidenceRecord.signal == signal)
        async with self.c.db.session() as s:
            total = (
                await s.execute(select(func.count()).select_from(EvidenceRecord).where(*conds))
            ).scalar_one()
            rows = (
                (
                    await s.execute(
                        select(EvidenceRecord)
                        .where(*conds)
                        .order_by(EvidenceRecord.score.desc())
                        .limit(limit)
                        .offset(offset)
                    )
                )
                .scalars()
                .all()
            )
        return list(rows), int(total)

    # ------------------------------------------------------------------ demo environment
    async def _enforce_demo_quota(self, p: Principal) -> None:
        """Each demo writes ~20k telemetry rows: cap runs per tenant per day and age out old demo data."""
        now = datetime.now(UTC)
        async with self.c.db.session() as s:
            recent = await s.scalar(
                select(func.count())
                .select_from(Incident)
                .where(
                    Incident.tenant_id == p.tenant_id,
                    Incident.environment == "demo",
                    Incident.created_at >= now - timedelta(days=1),
                )
            )
            if int(recent or 0) >= self.c.settings.demo_daily_limit:
                raise RateLimited(
                    f"demo limit reached ({self.c.settings.demo_daily_limit} per 24h for this organisation)"
                )
            cutoff = now - timedelta(days=self.c.settings.demo_retention_days)
            for model, col in (
                (TelemetryEventRecord, TelemetryEventRecord.timestamp),
                (MetricPointRecord, MetricPointRecord.timestamp),
                (SpanRecord, SpanRecord.start),
                (ChangeEventRecord, ChangeEventRecord.timestamp),
            ):
                await s.execute(delete(model).where(model.tenant_id == p.tenant_id, col < cutoff))

    async def create_demo(self, p: Principal, scenario: str) -> Incident:
        """Generate scenario telemetry ending *now* into the tenant's store and open a symptom-level incident."""
        try:
            spec = get_scenario(scenario)
        except KeyError as exc:
            raise ValidationFailed(str(exc)) from exc
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot create demo incidents")
        await self._enforce_demo_quota(p)
        start = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=spec.duration_min)
        sim = Simulator(spec, start=start)
        await write_result(self.c.store, p.tenant_id, sim.generate())
        alert = sim.onset + timedelta(minutes=3)
        title = (
            "Network security alert: anomalous traffic detected by sensors"
            if spec.domain == "security"
            else "Elevated error rate / latency on customer-facing services"
        )
        return await self.create(
            p,
            title,
            f"[demo scenario] Alert fired by monitoring. Scenario id: {spec.scenario_id}",
            alert - timedelta(minutes=10),
            sim.end,
            [],
            environment="demo",
            simulation={"scenario_id": spec.scenario_id, "start": start.isoformat()},
        )


def _sim_for(inc: Incident) -> Simulator | None:
    if not inc.simulation:
        return None
    sim = Simulator(
        get_scenario(inc.simulation["scenario_id"]), start=datetime.fromisoformat(inc.simulation["start"])
    )
    if inc.simulation.get("resolved_at"):
        sim.resolved_at = datetime.fromisoformat(inc.simulation["resolved_at"])
    return sim


class InvestigationService:
    def __init__(self, c: Container, incidents: IncidentService) -> None:
        self.c = c
        self.incidents = incidents

    async def create(
        self, p: Principal, incident_id: str, idempotency_key: str | None
    ) -> tuple[Investigation, bool]:
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot start investigations")
        inc = await self.incidents.get(p, incident_id)
        async with self.c.db.session() as s:
            if idempotency_key:
                existing = (
                    await s.execute(
                        select(Investigation).where(
                            Investigation.tenant_id == p.tenant_id,
                            Investigation.idempotency_key == idempotency_key,
                        )
                    )
                ).scalar_one_or_none()
                if existing:
                    return existing, False
            running = (
                await s.execute(
                    select(Investigation).where(
                        Investigation.incident_id == inc.id, Investigation.status.in_(["queued", "running"])
                    )
                )
            ).scalar_one_or_none()
            if running:
                raise ConflictError(f"investigation {running.id} is already in progress for this incident")
            inv = Investigation(
                tenant_id=p.tenant_id,
                incident_id=inc.id,
                idempotency_key=idempotency_key,
                created_by=p.user_id,
                mode="deterministic" if self.c.settings.deterministic_mode else "llm-assisted",
            )
            s.add(inv)
            await s.flush()
        return inv, True

    async def get(self, p: Principal, investigation_id: str) -> Investigation:
        async with self.c.db.session() as s:
            inv = (
                await s.execute(
                    select(Investigation).where(
                        Investigation.id == investigation_id, Investigation.tenant_id == p.tenant_id
                    )
                )
            ).scalar_one_or_none()
        if inv is None:
            raise NotFoundError("investigation not found")
        return inv

    async def for_incident(self, p: Principal, incident_id: str) -> list[Investigation]:
        await self.incidents.get(p, incident_id)
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(Investigation)
                        .where(
                            Investigation.incident_id == incident_id, Investigation.tenant_id == p.tenant_id
                        )
                        .order_by(Investigation.created_at.desc())
                    )
                )
                .scalars()
                .all()
            )
        return list(rows)

    async def events(
        self, p: Principal, investigation_id: str, after_id: int = 0
    ) -> list[InvestigationEvent]:
        await self.get(p, investigation_id)
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(InvestigationEvent)
                        .where(
                            InvestigationEvent.investigation_id == investigation_id,
                            InvestigationEvent.id > after_id,
                        )
                        .order_by(InvestigationEvent.id)
                        .limit(500)
                    )
                )
                .scalars()
                .all()
            )
        return list(rows)

    async def cancel(self, p: Principal, investigation_id: str) -> Investigation:
        inv = await self.get(p, investigation_id)
        if inv.status in TERMINAL:
            raise ConflictError(f"investigation already {inv.status}")
        async with self.c.db.session() as s:
            row = await s.get(Investigation, inv.id)
            assert row is not None
            row.cancel_requested = True
            if row.status in ("queued", "awaiting_approval"):
                row.status, row.finished_at = "cancelled", datetime.now(UTC)
        await self.c.audit.record(
            p.tenant_id, p.email or p.user_id, "investigation:cancel", inv.id, "success", {}
        )
        return await self.get(p, investigation_id)

    # ------------------------------------------------------------------ execution (worker side)
    async def _progress_fn(self, inv: Investigation) -> Any:
        async def progress(stage: str, message: str, payload: dict[str, Any]) -> None:
            async with self.c.db.session() as s:
                s.add(
                    InvestigationEvent(
                        investigation_id=inv.id,
                        tenant_id=inv.tenant_id,
                        stage=stage,
                        message=message[:2000],
                        payload=payload,
                    )
                )
                row = await s.get(Investigation, inv.id)
                if row is not None:
                    row.stage = stage
                    if row.cancel_requested:
                        raise asyncio.CancelledError("cancel requested")

        return progress

    def _sim_hooks(self, inc: Incident) -> tuple[ActionExecutor | None, Any]:
        sim = _sim_for(inc)
        if sim is None or self.c.settings.remediation_executor != "simulation":
            return None, None
        store, db = self.c.store, self.c.db

        async def post_action(actions: list[RemediationAction], at: datetime) -> tuple[datetime, datetime]:
            settle = timedelta(minutes=10)
            await write_result(store, inc.tenant_id, sim.generate(at, at + settle))  # simulated fast-forward
            async with db.session() as s:
                row = await s.get(Incident, inc.id)
                if row is not None and sim.resolved_at:
                    row.simulation = {**(row.simulation or {}), "resolved_at": sim.resolved_at.isoformat()}
            return at, at + settle

        return SimulationExecutor({"": sim}), post_action

    async def _lock(self, investigation_id: str) -> Any:
        if self.c.redis is None:
            return None
        lock = self.c.redis.lock(
            f"nexus:investigation:{investigation_id}",
            timeout=self.c.settings.investigation_deadline_seconds + 120,
            blocking=False,
        )
        if not await lock.acquire():
            raise ConflictError("investigation is being processed by another worker")
        return lock

    async def run(self, investigation_id: str, resume_value: Any = None, resume: bool = False) -> str:
        """Execute (or resume) an investigation. Idempotent: terminal investigations are not re-run."""
        lock = await self._lock(investigation_id)
        try:
            async with self.c.db.session() as s:
                inv = await s.get(Investigation, investigation_id)
                if inv is None:
                    raise NotFoundError("investigation not found")
                if inv.status in TERMINAL:
                    return inv.status
                if resume_value is not None and inv.status not in ("awaiting_approval", "remediating"):
                    return inv.status  # approval already consumed by another resume
                if inv.cancel_requested:
                    inv.status = "cancelled"
                    return "cancelled"
                inc = await s.get(Incident, inv.incident_id)
                assert inc is not None
                inv.status, inv.attempts = "running", inv.attempts + 1
                inv.started_at = inv.started_at or datetime.now(UTC)
                inc.status = "investigating"
            executor, post_action = self._sim_hooks(inc)
            principal_role = "admin"  # the workflow itself is trusted; user authorisation happened at the API
            rt = self.c.engine.runtime(
                inv.tenant_id,
                f"investigation:{inv.id}",
                principal_role,
                inv.id,
                progress=await self._progress_fn(inv),
                post_action=post_action,
                executor=executor,
            )
            ctx = IncidentContext(
                incident_id=inc.id,
                tenant_id=inc.tenant_id,
                title=inc.title,
                description=inc.description,
                window_start=inc.window_start,
                window_end=inc.window_end,
                services_hint=list(inc.services or []),
                environment=inc.environment,
                domain_hint=Domain.SECURITY if inc.domain == "security" else None,
            )
            try:
                if resume or resume_value is not None:
                    out = await self.c.engine.resume(inv.id, rt, resume_value)
                else:
                    out = await self.c.engine.start(ctx, rt, inv.id)
            except asyncio.CancelledError:
                await self._finish(inv.id, "cancelled", None, "cancelled by user")
                return "cancelled"
            except Exception as exc:
                log.exception("investigation %s failed", inv.id)
                await self._finish(inv.id, "failed", None, public_error(exc)[:2000])
                return "failed"
            await self._persist(inv.id, out, rt.tool_ctx.budget.calls)
            async with self.c.db.session() as s:
                row = await s.get(Investigation, inv.id)
                return row.status if row else "unknown"
        finally:
            if lock is not None:
                with contextlib.suppress(Exception):  # the lock may already have expired
                    await lock.release()

    async def _finish(
        self, inv_id: str, status: str, result: dict[str, Any] | None, error: str | None
    ) -> None:
        async with self.c.db.session() as s:
            row = await s.get(Investigation, inv_id)
            if row is None:
                return
            row.status, row.error, row.finished_at = status, error, datetime.now(UTC)
            if result is not None:
                row.result = result
            inc = await s.get(Incident, row.incident_id)
            if inc is not None and status in ("failed", "cancelled"):
                inc.status = "open"

    async def _persist(self, inv_id: str, out: dict[str, Any], tool_calls: int) -> None:
        interrupted = bool(out.get("__interrupt__"))
        report = out.get("report")
        plan = RemediationPlan.model_validate(out["remediation"]) if out.get("remediation") else None
        async with self.c.db.session() as s:
            inv = await s.get(Investigation, inv_id)
            assert inv is not None
            inc = await s.get(Incident, inv.incident_id)
            assert inc is not None
            existing = set(
                (
                    await s.execute(
                        select(EvidenceRecord.evidence_id).where(EvidenceRecord.investigation_id == inv_id)
                    )
                )
                .scalars()
                .all()
            )
            for eid, e in (out.get("evidence") or {}).items():
                if eid in existing:
                    continue
                s.add(
                    EvidenceRecord(
                        evidence_id=eid,
                        investigation_id=inv_id,
                        incident_id=inc.id,
                        tenant_id=inc.tenant_id,
                        signal=e["signal"],
                        kind=e["kind"],
                        agent=e["agent"],
                        summary=e["summary"][:4000],
                        service=e.get("service") or e.get("host"),
                        timestamp=datetime.fromisoformat(e["timestamp"]) if e.get("timestamp") else None,
                        tags=e.get("tags", []),
                        references=e.get("references", []),
                        data=e.get("data", {}),
                        score=e.get("score", 0.0),
                    )
                )
            if plan:
                for a in plan.actions:
                    row = await s.get(RemediationActionRecord, a.action_id)
                    if row is None:
                        row = RemediationActionRecord(
                            id=a.action_id,
                            tenant_id=inc.tenant_id,
                            incident_id=inc.id,
                            investigation_id=inv_id,
                            action_type=a.action_type.value,
                            target=a.target,
                            description=a.description,
                            risk=a.risk.value,
                            preconditions=a.preconditions,
                            expected_result=a.expected_result,
                            parameters={k: v for k, v in a.parameters.items() if not k.startswith("_")},
                        )
                        s.add(row)
                    if a.execution_status.value != "not_started":
                        row.execution_status, row.execution_output = (
                            a.execution_status.value,
                            a.execution_output,
                        )
            snapshot = {
                k: out.get(k)
                for k in (
                    "plan",
                    "hypotheses",
                    "evaluations",
                    "agent_reports",
                    "errors",
                    "llm_notes",
                    "verification",
                    "status",
                    "onset",
                )
            }
            inv.result, inv.tool_calls = snapshot, inv.tool_calls + tool_calls
            inv.tokens_used = self.c.models.tracker.total_tokens
            inv.cost_usd = self.c.models.tracker.total_cost
            if report:
                inc.report = {
                    **report,
                    "remediation": out.get("remediation"),
                    "verification": out.get("verification"),
                }
                inc.category, inc.domain, inc.severity = (
                    report["category"],
                    report["domain"],
                    report["severity"],
                )
            if interrupted:
                inv.status, inc.status = "awaiting_approval", "awaiting_approval"
            else:
                inv.status, inv.finished_at = "completed", datetime.now(UTC)
                st = out.get("status")
                inc.status = {"resolved": "resolved", "unresolved": "unresolved"}.get(str(st), "investigated")


class RemediationService:
    def __init__(self, c: Container, incidents: IncidentService) -> None:
        self.c = c
        self.incidents = incidents

    async def get(self, p: Principal, action_id: str) -> RemediationActionRecord:
        async with self.c.db.session() as s:
            row = (
                await s.execute(
                    select(RemediationActionRecord).where(
                        RemediationActionRecord.id == action_id,
                        RemediationActionRecord.tenant_id == p.tenant_id,
                    )
                )
            ).scalar_one_or_none()
        if row is None:
            raise NotFoundError("remediation action not found")
        return row

    async def list_actions(
        self, p: Principal, status: str | None, limit: int
    ) -> list[RemediationActionRecord]:
        conds = [RemediationActionRecord.tenant_id == p.tenant_id]
        if status:
            conds.append(RemediationActionRecord.approval_status == status)
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(RemediationActionRecord)
                        .where(*conds)
                        .order_by(RemediationActionRecord.created_at.desc())
                        .limit(limit)
                    )
                )
                .scalars()
                .all()
            )
        return list(rows)

    async def propose(
        self, p: Principal, incident_id: str, hypothesis_id: str | None
    ) -> list[RemediationActionRecord]:
        """Generate allowlisted actions for a hypothesis in the incident's report (recommendation only)."""
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot propose remediation")
        inc = await self.incidents.get(p, incident_id)
        hyps = [RootCauseHypothesis.model_validate(h) for h in (inc.report or {}).get("hypotheses", [])]
        hyp = next(
            (h for h in hyps if h.hypothesis_id == hypothesis_id),
            hyps[0] if hyps and not hypothesis_id else None,
        )
        if hyp is None:
            raise NotFoundError("hypothesis not found in the incident report")
        plan = plan_remediation(hyp, [], inc.id)
        rows = []
        async with self.c.db.session() as s:
            for a in plan.actions:
                row = await s.get(RemediationActionRecord, a.action_id)
                if row is None:
                    row = RemediationActionRecord(
                        id=a.action_id,
                        tenant_id=p.tenant_id,
                        incident_id=inc.id,
                        action_type=a.action_type.value,
                        target=a.target,
                        description=a.description,
                        risk=a.risk.value,
                        preconditions=a.preconditions,
                        expected_result=a.expected_result,
                        parameters=a.parameters,
                    )
                    s.add(row)
                rows.append(row)
        return rows

    async def decide(
        self, p: Principal, action_id: str, approve: bool, reason: str = ""
    ) -> tuple[RemediationActionRecord, str | None]:
        """Admin approval/rejection. Returns the record and the investigation id to resume once all are decided."""
        if not p.is_admin:
            raise ForbiddenError("only admins can approve or reject remediation actions")
        row = await self.get(p, action_id)
        if row.approval_status != ApprovalStatus.PENDING.value:
            raise ConflictError(f"action already {row.approval_status}")
        resume_id = None
        async with self.c.db.session() as s:
            rec = await s.get(RemediationActionRecord, action_id)
            assert rec is not None
            rec.approval_status = "approved" if approve else "rejected"
            rec.decided_by, rec.decided_at = p.user_id, datetime.now(UTC)
            if rec.investigation_id:
                inv = await s.get(Investigation, rec.investigation_id)
                pending = (
                    await s.execute(
                        select(func.count())
                        .select_from(RemediationActionRecord)
                        .where(
                            RemediationActionRecord.investigation_id == rec.investigation_id,
                            RemediationActionRecord.approval_status == "pending",
                        )
                    )
                ).scalar_one()
                # resume as soon as one action is approved (undecided actions are never executed) or all are rejected
                if inv is not None and inv.status == "awaiting_approval" and (approve or pending == 0):
                    resume_id = inv.id
                    inv.status = (
                        "remediating"  # claimed in the same transaction: later decisions won't resume twice
                    )
                    # the resumed run only executes what was approved by now; the rest can no longer be decided
                    await s.execute(
                        update(RemediationActionRecord)
                        .where(
                            RemediationActionRecord.investigation_id == rec.investigation_id,
                            RemediationActionRecord.approval_status == ApprovalStatus.PENDING.value,
                        )
                        .values(approval_status=ApprovalStatus.EXPIRED.value)
                    )
            row = rec
        await self.c.audit.record(
            p.tenant_id,
            p.email or p.user_id,
            f"remediation:{'approve' if approve else 'reject'}",
            action_id,
            "success",
            {"reason": reason[:500]},
        )
        return row, resume_id

    async def decisions(self, investigation_id: str) -> dict[str, str]:
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(RemediationActionRecord).where(
                            RemediationActionRecord.investigation_id == investigation_id
                        )
                    )
                )
                .scalars()
                .all()
            )
        return {r.id: r.approval_status for r in rows if r.approval_status in ("approved", "rejected")}
