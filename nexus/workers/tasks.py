"""Background execution: inline asyncio runner (lite mode) or Celery (Redis broker).

Celery tasks are idempotent (terminal investigations are skipped, Redis lock prevents double execution),
acks are late so a crashed worker's task is redelivered, and LangGraph checkpoints let a redelivered task
resume from the last completed node instead of starting over.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Protocol

from nexus.config import Settings, TaskBackend

log = logging.getLogger(__name__)


class TaskRunner(Protocol):
    async def run_investigation(self, investigation_id: str) -> None: ...
    async def resume_investigation(self, investigation_id: str, decisions: dict[str, str] | None) -> None: ...
    async def run_evaluation(self, evaluation_id: str) -> None: ...


class InlineRunner:
    """Runs work as tracked asyncio tasks inside the API process (bounded concurrency)."""

    def __init__(self, services: Any, max_concurrency: int = 4) -> None:
        self.services = services
        self.sem = asyncio.Semaphore(max_concurrency)
        self.tasks: set[asyncio.Task[Any]] = set()

    def _spawn(self, coro: Any) -> None:
        async def guarded() -> None:
            async with self.sem:
                try:
                    await coro
                except Exception:
                    log.exception("background task failed")

        task = asyncio.create_task(guarded())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def run_investigation(self, investigation_id: str) -> None:
        self._spawn(self.services.investigations.run(investigation_id))

    async def resume_investigation(self, investigation_id: str, decisions: dict[str, str] | None) -> None:
        value = {"decisions": decisions} if decisions is not None else None
        self._spawn(self.services.investigations.run(investigation_id, resume_value=value, resume=True))

    async def run_evaluation(self, evaluation_id: str) -> None:
        self._spawn(self.services.evaluations.run(evaluation_id))

    async def drain(self, timeout: float = 30) -> None:
        if self.tasks:
            await asyncio.wait(self.tasks, timeout=timeout)


class CeleryRunner:
    def __init__(self, settings: Settings) -> None:
        from nexus.workers.celery_app import app

        self.app = app

    async def run_investigation(self, investigation_id: str) -> None:
        self.app.send_task(
            "nexus.run_investigation", args=[investigation_id], task_id=f"inv-{investigation_id}"
        )

    async def resume_investigation(self, investigation_id: str, decisions: dict[str, str] | None) -> None:
        self.app.send_task("nexus.resume_investigation", args=[investigation_id, decisions])

    async def run_evaluation(self, evaluation_id: str) -> None:
        self.app.send_task("nexus.run_evaluation", args=[evaluation_id], task_id=f"eval-{evaluation_id}")


class SyncRunner:
    """Awaits work inside the request. For serverless hosts (e.g. Vercel) where nothing may run after the response;
    investigations stop at the approval interrupt, so each request stays within a few seconds."""

    def __init__(self, services: Any) -> None:
        self.services = services

    async def run_investigation(self, investigation_id: str) -> None:
        await self.services.investigations.run(investigation_id)

    async def resume_investigation(self, investigation_id: str, decisions: dict[str, str] | None) -> None:
        value = {"decisions": decisions} if decisions is not None else None
        await self.services.investigations.run(investigation_id, resume_value=value, resume=True)

    async def run_evaluation(self, evaluation_id: str) -> None:
        await self.services.evaluations.run(evaluation_id)


def build_runner(settings: Settings, services: Any) -> TaskRunner:
    if settings.task_backend == TaskBackend.CELERY:
        return CeleryRunner(settings)
    if settings.task_backend == TaskBackend.SYNC:
        return SyncRunner(services)
    return InlineRunner(services)
