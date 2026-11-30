"""FastAPI dependencies: service bundle, authenticated principal, role checks, pagination."""

from __future__ import annotations

import asyncio
from typing import Annotated

import jwt
from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from nexus.application.auth_service import Principal
from nexus.application.errors import AuthError, ForbiddenError
from nexus.application.services import Services
from nexus.security.auth import decode_access_token

bearer = HTTPBearer(auto_error=False)


_init_lock = asyncio.Lock()


async def get_services(request: Request) -> Services:
    """Services are built in the lifespan; hosts that skip ASGI lifespan (some serverless runtimes) build lazily."""
    state = request.app.state
    if getattr(state, "services", None) is None:
        async with _init_lock:
            if getattr(state, "services", None) is None:
                from nexus.application.services import build_services

                state.services = await build_services(state.settings)
    services: Services = state.services
    return services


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
