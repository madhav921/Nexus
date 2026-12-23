"""FastAPI dependencies: service bundle, authenticated principal, role checks, pagination."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Annotated

import jwt
from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.datastructures import State

from nexus.application.auth_service import Principal
from nexus.application.errors import AuthError, ForbiddenError
from nexus.application.services import Services, build_services
from nexus.security.auth import decode_access_token

log = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)

_CRED_RE = re.compile(r"(\w+://)[^/@\s]+@")


def describe_startup_error(exc: BaseException) -> str:
    """One-line, credential-free summary of an exception and its root cause."""
    root: BaseException = exc
    seen = {id(exc)}
    while True:
        nxt = root.__cause__ or (None if root.__suppress_context__ else root.__context__)
        if nxt is None or id(nxt) in seen:
            break
        seen.add(id(nxt))
        root = nxt
    parts = [f"{type(exc).__name__}: {exc}"]
    if root is not exc:
        parts.append(f"caused by {type(root).__name__}: {root}")
    text = _CRED_RE.sub(r"\1***@", " | ".join(parts)).replace("\n", " ")
    return text[:400]


class ServiceStartupError(ConnectionError):
    """The services (in practice: the database) are not available yet; mapped to 503 + Retry-After."""


_RETRY_AFTER_FAILURE_S = 5.0


async def _build(state: State) -> Services:
    services = await build_services(state.settings)
    state.services = services
    state.startup_error = None
    try:
        recovered = await services.recover_stale()
        if recovered:
            log.info("re-queued %d stale investigations", recovered)
    except Exception:
        log.exception("stale investigation recovery failed")
    return services


async def ensure_services(state: State) -> Services:
    """Return the service bundle, building it once and never waiting longer than ``startup_wait_seconds``.

    Callers share one build task. A slow build is not cancelled when a caller gives up, so a fresh database
    can finish its checkpoint setup, and a failed build is retried at most every few seconds. That keeps the
    static UI and ``/health`` responsive while the database is paused or unreachable.
    """
    if getattr(state, "services", None) is not None:
        ready: Services = state.services
        return ready
    task: asyncio.Task[Services] | None = getattr(state, "services_task", None)
    if task is not None and task.done():
        failed_at = getattr(state, "services_failed_at", None)
        if failed_at is None:
            state.services_failed_at = failed_at = time.monotonic()
        if time.monotonic() - failed_at < _RETRY_AFTER_FAILURE_S:
            raise ServiceStartupError("services unavailable")
        task = None
    if task is None:
        task = asyncio.create_task(_build(state))
        state.services_task, state.services_failed_at = task, None
        task.add_done_callback(lambda t: _record_failure(state, t))
    try:
        return await asyncio.wait_for(asyncio.shield(task), state.settings.startup_wait_seconds)
    except Exception as exc:
        raise ServiceStartupError("services unavailable") from exc


def _record_failure(state: State, task: asyncio.Task[Services]) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        state.services_failed_at = time.monotonic()
        state.startup_error = describe_startup_error(exc)
        log.error("service initialisation failed: %s", state.startup_error)


async def get_services(request: Request) -> Services:
    """Services are built in the lifespan; hosts that skip ASGI lifespan (some serverless runtimes) build lazily."""
    return await ensure_services(request.app.state)


ServicesDep = Annotated[Services, Depends(get_services)]


def current_principal(
    services: ServicesDep, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> Principal:
    if creds is None or creds.scheme.lower() != "bearer":
        raise AuthError("missing bearer token")
    try:
        claims = decode_access_token(services.container.settings, creds.credentials)
    except jwt.PyJWTError as exc:
        raise AuthError("invalid or expired token") from exc
    return Principal(user_id=claims["sub"], tenant_id=claims["tid"], role=claims["role"])


PrincipalDep = Annotated[Principal, Depends(current_principal)]


def require_admin(p: PrincipalDep) -> Principal:
    if not p.is_admin:
        raise ForbiddenError("admin role required")
    return p


AdminDep = Annotated[Principal, Depends(require_admin)]


class Page:
    def __init__(self, limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0, le=100000)) -> None:
        self.limit = limit
        self.offset = offset


PageDep = Annotated[Page, Depends(Page)]
