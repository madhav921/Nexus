"""Celery application. Run with: ``celery -A nexus.workers.celery_app worker -l info``."""

from __future__ import annotations

import asyncio
from typing import Any

from celery import Celery
from celery.signals import worker_process_shutdown

from nexus.config import get_settings

settings = get_settings()
broker = settings.redis_url or "redis://localhost:6379/0"
app = Celery("nexus", broker=broker, backend=broker)
app.conf.update(
    task_acks_late=True,  # redeliver if a worker dies mid-task; checkpoints make the re-run resume
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_time_limit=settings.investigation_deadline_seconds + 120,
    task_soft_time_limit=settings.investigation_deadline_seconds + 60,
    task_default_retry_delay=10,
    broker_connection_retry_on_startup=True,
    task_serializer="json",
    accept_content=["json"],
    result_expires=86400,
)

_loop: asyncio.AbstractEventLoop | None = None
_services: Any = None


def _run(coro_factory: Any) -> Any:
    """Each worker process keeps one event loop and one container (DB pools, checkpointer)."""
    global _loop, _services
    if _loop is None:
        _loop = asyncio.new_event_loop()
    if _services is None:
        from nexus.application.services import build_services

        _services = _loop.run_until_complete(build_services(settings, worker=True))
    return _loop.run_until_complete(coro_factory(_services))


@app.task(
    name="nexus.run_investigation",
    bind=True,
    max_retries=2,
    autoretry_for=(ConnectionError, OSError),
    retry_backoff=True,
)
def run_investigation(self: Any, investigation_id: str) -> str:
    return str(_run(lambda s: s.investigations.run(investigation_id)))


@app.task(
    name="nexus.resume_investigation",
    bind=True,
    max_retries=2,
    autoretry_for=(ConnectionError, OSError),
    retry_backoff=True,
)
def resume_investigation(self: Any, investigation_id: str, decisions: dict[str, str] | None) -> str:
    value = {"decisions": decisions} if decisions is not None else None
    return str(_run(lambda s: s.investigations.run(investigation_id, resume_value=value, resume=True)))


@app.task(name="nexus.run_evaluation", bind=True, max_retries=0)
def run_evaluation(self: Any, evaluation_id: str) -> str:
    return str(_run(lambda s: s.evaluations.run(evaluation_id)))


@worker_process_shutdown.connect
def _shutdown(**_: Any) -> None:
    if _services is not None and _loop is not None:
        _loop.run_until_complete(_services.container.close())
