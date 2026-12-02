"""Service bundle: knowledge, ingestion, integrations, evaluations — plus the factory wiring every service."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx
from sqlalchemy import select

from nexus.application.auth_service import AuthService, Principal
from nexus.application.container import Container, build_container
from nexus.application.errors import ForbiddenError, NotFoundError, ValidationFailed, public_error
from nexus.application.incident_service import IncidentService, InvestigationService, RemediationService
from nexus.application.observability_service import ObservabilityService
from nexus.config import Settings, TaskBackend, TelemetryBackend
from nexus.evaluation.benchmark import run_benchmark, write_report
from nexus.infrastructure.db.models import EvaluationRun, Incident, Investigation, QuarantineRecord
from nexus.ingestion.base import IngestResult
from nexus.ingestion.registry import available_sources, disabled_sources, get_source
from nexus.knowledge.base import HistoricalIncidentIn
from nexus.knowledge.seed import seed_knowledge
from nexus.workers.tasks import TaskRunner, build_runner

log = logging.getLogger(__name__)


class KnowledgeService:
    def __init__(self, c: Container) -> None:
        self.c = c

    async def add_document(
        self,
        p: Principal,
        title: str,
        text: str,
        doc_type: str,
        source: str,
        services: list[str],
        tags: list[str],
        visibility: str,
    ) -> tuple[str, bool]:
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot add knowledge")
        if visibility == "admin" and not p.is_admin:
            raise ForbiddenError("only admins can add admin-only documents")
        try:
            return await self.c.knowledge.add_document(
                p.tenant_id, title, text, doc_type, source, services, tags, p.user_id, visibility
            )
        except ValueError as exc:
            raise ValidationFailed(str(exc)) from exc

    async def list_documents(self, p: Principal) -> list[dict[str, Any]]:
        return await self.c.knowledge.store.list_documents(p.tenant_id, p.is_admin)

    async def import_incidents(self, p: Principal, items: list[HistoricalIncidentIn]) -> int:
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot import incidents")
        return await self.c.knowledge.import_incidents(p.tenant_id, items)

    async def search(self, p: Principal, query: str, k: int) -> dict[str, Any]:
        return {
            "incidents": [
                i.model_dump() for i in await self.c.knowledge.search_incidents(p.tenant_id, query, k)
            ],
            "runbooks": [
                c.model_dump()
                for c in await self.c.knowledge.search_runbooks(
                    p.tenant_id, query, k, include_admin=p.is_admin
                )
            ],
        }

    async def seed(self, p: Principal) -> dict[str, int]:
        return await seed_knowledge(self.c.knowledge, p.tenant_id)


class IngestService:
    def __init__(self, c: Container) -> None:
        self.c = c

    async def ingest_lines(
        self, p: Principal, source: str, lines: list[str], options: dict[str, Any]
    ) -> dict[str, int]:
        if p.role == "viewer":
            raise ForbiddenError("viewers cannot ingest data")
        try:
            src = get_source(source)
            result = src.parse_lines(lines, **options)
        except (KeyError, ValueError) as exc:
            raise ValidationFailed(str(exc)) from exc
        return await self.write(p.tenant_id, result)

    async def write(self, tenant_id: str, result: IngestResult) -> dict[str, int]:
        await self.c.store.write_events(tenant_id, result.events)
        await self.c.store.write_metrics(tenant_id, result.metrics)
        await self.c.store.write_spans(tenant_id, result.spans)
        await self.c.store.write_changes(tenant_id, result.changes)
        if result.quarantined:
            async with self.c.db.session() as s:
                s.add_all(
                    QuarantineRecord(
                        tenant_id=tenant_id, source=q.source, reason=q.reason[:1000], raw=q.raw, line=q.line
                    )
                    for q in result.quarantined[:1000]
                )
        return result.counts


class IntegrationService:
    def __init__(self, c: Container) -> None:
        self.c = c

    def list_integrations(self) -> list[dict[str, Any]]:
        s = self.c.settings
        off = disabled_sources()
        sources = [
            {"name": n, "kind": "ingestion", "description": cls.description, "enabled": n not in off}
            for n, cls in available_sources().items()
        ]
        sources += [{"name": n, "kind": "ingestion", "enabled": False} for n in off]
        backends = [
            {
                "name": "opensearch",
                "kind": "logs",
                "enabled": bool(s.opensearch_url),
                "url": s.opensearch_url,
            },
            {
                "name": "prometheus",
                "kind": "metrics",
                "enabled": bool(s.prometheus_url),
                "url": s.prometheus_url,
            },
            {"name": "tempo", "kind": "traces", "enabled": bool(s.tempo_url), "url": s.tempo_url},
            {"name": "loki", "kind": "logs", "enabled": bool(s.loki_url), "url": s.loki_url},
            {"name": "kafka", "kind": "stream", "enabled": bool(s.kafka_bootstrap)},
            {"name": "github", "kind": "changes", "enabled": bool(s.github_token)},
            {"name": "langfuse", "kind": "observability", "enabled": bool(s.langfuse_host)},
            {
                "name": "llm",
                "kind": "model",
                "enabled": not s.deterministic_mode,
                "model": s.investigation_model or "deterministic",
                "embedding": s.embedding_model,
            },
        ]
        return [{**b, "telemetry_backend": s.telemetry_backend.value} for b in backends] + sources

    async def health(self) -> list[dict[str, Any]]:
        s = self.c.settings
        out: list[dict[str, Any]] = []
        try:
            async with self.c.db.session() as sess:
                await sess.execute(select(1))
            out.append({"name": "database", "status": "ok"})
        except Exception as exc:
            out.append({"name": "database", "status": "error", "detail": type(exc).__name__})
        if self.c.redis is not None:
            try:
                await self.c.redis.ping()
                out.append({"name": "redis", "status": "ok"})
            except Exception as exc:
                out.append({"name": "redis", "status": "error", "detail": type(exc).__name__})
        probes = {
            "opensearch": (s.opensearch_url, "/_cluster/health"),
            "prometheus": (s.prometheus_url, "/-/ready"),
            "tempo": (s.tempo_url, "/ready"),
            "loki": (s.loki_url, "/ready"),
            "langfuse": (s.langfuse_host, "/api/public/health"),
        }
        async with httpx.AsyncClient(timeout=3) as client:
            for name, (url, path) in probes.items():
                if not url:
                    out.append({"name": name, "status": "disabled"})
                    continue
                try:
                    r = await client.get(url.rstrip("/") + path)
                    out.append(
                        {
                            "name": name,
                            "status": "ok" if r.status_code < 400 else "degraded",
                            "http": r.status_code,
                        }
                    )
                except httpx.HTTPError as exc:
                    out.append({"name": name, "status": "unreachable", "detail": type(exc).__name__})
        out.append({"name": "telemetry_backend", "status": "ok", "detail": s.telemetry_backend.value})
        if s.telemetry_backend == TelemetryBackend.LIVE and not any(
            x["status"] == "ok" for x in out if x["name"] in ("opensearch", "prometheus", "tempo")
        ):
            out.append(
                {"name": "live_telemetry", "status": "degraded", "detail": "no live backend reachable"}
            )
        return out

    async def test(self, name: str) -> dict[str, Any]:
        for item in await self.health():
            if item["name"] == name:
                return item
        raise NotFoundError(f"unknown integration {name!r}")


class EvaluationService:
    def __init__(self, c: Container) -> None:
        self.c = c

    async def create(self, p: Principal, config: dict[str, Any]) -> EvaluationRun:
        if not p.is_admin:
            raise ForbiddenError("admin role required to run evaluations")
        async with self.c.db.session() as s:
            run = EvaluationRun(tenant_id=p.tenant_id, config=config)
            s.add(run)
            await s.flush()
        return run

    async def run(self, evaluation_id: str) -> str:
        async with self.c.db.session() as s:
            run = await s.get(EvaluationRun, evaluation_id)
            if run is None or run.status in ("completed", "failed"):
                return run.status if run else "missing"
            run.status = "running"
            cfg = dict(run.config)
        try:
            report = await run_benchmark(
                self.c.settings,
                tiers=tuple(cfg.get("tiers") or ("standard", "hard", "control")),
                approaches=tuple(cfg.get("approaches") or ("direct_log", "rag", "nexus")),
                limit=cfg.get("limit"),
            )
            write_report(report, self.c.settings.reports_dir)
            status, results, err = (
                "completed",
                {k: v for k, v in report.items() if k != "cases"} | {"cases": report["cases"][:500]},
                None,
            )
        except Exception as exc:
            log.exception("evaluation failed")
            status, results, err = "failed", None, public_error(exc)
        async with self.c.db.session() as s:
            run = await s.get(EvaluationRun, evaluation_id)
            assert run is not None
            run.status, run.results, run.error, run.finished_at = status, results, err, datetime.now(UTC)
        return status

    async def get(self, p: Principal, evaluation_id: str) -> EvaluationRun:
        async with self.c.db.session() as s:
            run = (
                await s.execute(
                    select(EvaluationRun).where(
                        EvaluationRun.id == evaluation_id, EvaluationRun.tenant_id == p.tenant_id
                    )
                )
            ).scalar_one_or_none()
        if run is None:
            raise NotFoundError("evaluation not found")
        return run

    async def list_runs(self, p: Principal) -> list[EvaluationRun]:
        async with self.c.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(EvaluationRun)
                        .where(EvaluationRun.tenant_id == p.tenant_id)
                        .order_by(EvaluationRun.created_at.desc())
                        .limit(50)
                    )
                )
                .scalars()
                .all()
            )
        return list(rows)


@dataclass
class Services:
    container: Container
    auth: AuthService
    incidents: IncidentService
    investigations: InvestigationService
    remediation: RemediationService
    knowledge: KnowledgeService
    ingest: IngestService
    integrations: IntegrationService
    evaluations: EvaluationService
    runner: TaskRunner
    observability: ObservabilityService

    async def recover_stale(self) -> int:
        """Recovery after restart: re-queue investigations left 'running' by a dead process (resume from checkpoint)."""
        cutoff = datetime.now(UTC) - timedelta(
            seconds=self.container.settings.investigation_deadline_seconds + 60
        )
        async with self.container.db.session() as s:
            rows = (
                (
                    await s.execute(
                        select(Investigation).where(
                            Investigation.status.in_(["running", "queued"]), Investigation.created_at < cutoff
                        )
                    )
                )
                .scalars()
                .all()
            )
            if self.container.settings.task_backend == TaskBackend.SYNC:
                # Serverless: the request that ran it is gone and nothing may run in the background.
                # Do not re-run it inside this cold start; close it out so the incident can be re-investigated.
                for r in rows:
                    r.status, r.finished_at = "failed", datetime.now(UTC)
                    r.error = "interrupted: the request running this investigation ended; use Re-investigate"
                    inc = await s.get(Incident, r.incident_id)
                    if inc is not None and inc.status == "investigating":
                        inc.status = "open"
                return 0
            stale = [(r.id, r.status) for r in rows if r.attempts < 3]
            for r in rows:
                if r.attempts >= 3:
                    r.status, r.error = "failed", "abandoned after 3 attempts (dead-lettered)"
        for inv_id, status in stale:
            if status == "running":
                await self.runner.resume_investigation(inv_id, None)
            else:
                await self.runner.run_investigation(inv_id)
        return len(stale)


async def build_services(
    settings: Settings, worker: bool = False, container: Container | None = None
) -> Services:
    c = container or await build_container(settings)
    incidents = IncidentService(c)
    bundle = Services(
        c,
        AuthService(c.db, settings, c.audit),
        incidents,
        InvestigationService(c, incidents),
        RemediationService(c, incidents),
        KnowledgeService(c),
        IngestService(c),
        IntegrationService(c),
        EvaluationService(c),
        runner=cast(TaskRunner, None),
        observability=ObservabilityService(c),
    )
    bundle.runner = build_runner(settings, bundle)
    return bundle
