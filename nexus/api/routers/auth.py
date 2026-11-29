from __future__ import annotations

from fastapi import APIRouter, status

from nexus.api.deps import AdminDep, PrincipalDep, ServicesDep
from nexus.api.schemas import LoginIn, RefreshIn, RegisterIn, TokenOut, UserCreateIn, UserOut

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, services: ServicesDep) -> UserOut:
    p = await services.auth.register(body.email, body.password, body.organisation)
    return UserOut(user_id=p.user_id, tenant_id=p.tenant_id, role=p.role, email=p.email)


@router.post("/auth/login", response_model=TokenOut)
async def login(body: LoginIn, services: ServicesDep) -> TokenOut:
    t = await services.auth.login(body.email, body.password)
    return TokenOut(access_token=t.access_token, refresh_token=t.refresh_token, expires_in=t.expires_in)


@router.post("/auth/refresh", response_model=TokenOut)
async def refresh(body: RefreshIn, services: ServicesDep) -> TokenOut:
    t = await services.auth.refresh(body.refresh_token)
    return TokenOut(access_token=t.access_token, refresh_token=t.refresh_token, expires_in=t.expires_in)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(body: RefreshIn, services: ServicesDep) -> None:
    await services.auth.logout(body.refresh_token)


@router.get("/auth/me", response_model=UserOut)
async def me(p: PrincipalDep) -> UserOut:
    return UserOut(user_id=p.user_id, tenant_id=p.tenant_id, role=p.role, email=p.email)


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED, tags=["users"])
async def create_user(body: UserCreateIn, admin: AdminDep, services: ServicesDep) -> UserOut:
    p = await services.auth.create_user(admin, body.email, body.password, body.role)
    return UserOut(user_id=p.user_id, tenant_id=p.tenant_id, role=p.role, email=p.email)
