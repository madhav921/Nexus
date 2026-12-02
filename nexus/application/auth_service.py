"""User registration, login, refresh-token rotation (with reuse detection) and logout."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update

from nexus.application.errors import AuthError, ConflictError, ForbiddenError, RateLimited, ValidationFailed
from nexus.config import Settings
from nexus.infrastructure.db.audit import DbAudit
from nexus.infrastructure.db.models import AuditLog, RefreshToken, Tenant, User
from nexus.infrastructure.db.session import Database
from nexus.security.auth import (
    create_access_token,
    hash_password,
    hash_refresh_token,
    new_refresh_token,
    validate_password_strength,
    verify_password,
)

_DUMMY_HASH = hash_password("timing-equaliser-not-a-password")
ROLES = {"admin", "user", "viewer"}


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    role: str
    email: str = ""

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int
    token_type: str = "bearer"  # noqa: S105


class AuthService:
    def __init__(self, db: Database, settings: Settings, audit: DbAudit) -> None:
        self.db = db
        self.settings = settings
        self.audit = audit

    async def register(self, email: str, password: str, organisation: str) -> Principal:
        """Self-service registration creates a new, isolated tenant whose first user is its admin."""
        if not self.settings.allow_registration:
            raise ForbiddenError("self-service registration is disabled")
        try:
            validate_password_strength(password)
        except ValueError as exc:
            raise ValidationFailed(str(exc)) from exc
        email = email.strip().lower()
        async with self.db.session() as s:
            if (await s.execute(select(User).where(User.email == email))).scalar_one_or_none():
                raise ConflictError("an account with this email already exists")
            tenant = Tenant(name=organisation[:200])
            s.add(tenant)
            await s.flush()
            user = User(tenant_id=tenant.id, email=email, password_hash=hash_password(password), role="admin")
            s.add(user)
            await s.flush()
            principal = Principal(user.id, tenant.id, user.role, email)
        await self.audit.record(principal.tenant_id, email, "auth:register", principal.user_id, "success", {})
        return principal

    async def create_user(self, admin: Principal, email: str, password: str, role: str) -> Principal:
        if not admin.is_admin:
            raise ForbiddenError("admin role required")
        if role not in ROLES:
            raise ValidationFailed(f"role must be one of {sorted(ROLES)}")
        try:
            validate_password_strength(password)
        except ValueError as exc:
            raise ValidationFailed(str(exc)) from exc
        email = email.strip().lower()
        async with self.db.session() as s:
            if (await s.execute(select(User).where(User.email == email))).scalar_one_or_none():
                raise ConflictError("an account with this email already exists")
            user = User(
                tenant_id=admin.tenant_id, email=email, password_hash=hash_password(password), role=role
            )
            s.add(user)
            await s.flush()
            p = Principal(user.id, admin.tenant_id, role, email)
        await self.audit.record(
            admin.tenant_id, admin.email or admin.user_id, "user:create", p.user_id, "success", {"role": role}
        )
        return p

    async def _recent_failures(self, email: str) -> int:
        since = datetime.now(UTC) - timedelta(minutes=self.settings.login_lockout_minutes)
        async with self.db.session() as s:
            n = await s.scalar(
                select(func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.action == "auth:login",
                    AuditLog.outcome == "failure",
                    AuditLog.actor == email[:100],
                    AuditLog.created_at >= since,
                )
            )
        return int(n or 0)

    async def login(self, email: str, password: str) -> TokenPair:
        email = email.strip().lower()
        # Per-account lockout backed by the audit log, so it holds across processes and serverless
        # instances (the per-IP limiter is per instance unless Redis is configured).
        if await self._recent_failures(email) >= self.settings.login_max_failures:
            await self.audit.record(None, email, "auth:login", None, "locked", {})
            raise RateLimited(
                f"too many failed sign-in attempts; try again in {self.settings.login_lockout_minutes} minutes"
            )
        async with self.db.session() as s:
            user = (await s.execute(select(User).where(User.email == email))).scalar_one_or_none()
        ok = verify_password(password, user.password_hash if user else _DUMMY_HASH)
        if not user or not ok or not user.is_active:
            await self.audit.record(
                user.tenant_id if user else None, email, "auth:login", None, "failure", {}
            )
            raise AuthError("invalid email or password")
        await self.audit.record(user.tenant_id, email, "auth:login", user.id, "success", {})
        return await self._issue(user)

    async def _issue(self, user: User) -> TokenPair:
        token, digest = new_refresh_token()
        async with self.db.session() as s:
            s.add(
                RefreshToken(
                    user_id=user.id,
                    token_hash=digest,
                    expires_at=datetime.now(UTC) + timedelta(days=self.settings.refresh_token_days),
                )
            )
        return TokenPair(
            create_access_token(self.settings, user.id, user.tenant_id, user.role),
            token,
            self.settings.access_token_minutes * 60,
        )

    async def refresh(self, refresh_token: str) -> TokenPair:
        digest = hash_refresh_token(refresh_token)
        now = datetime.now(UTC)
        async with self.db.session() as s:
            row = (
                await s.execute(select(RefreshToken).where(RefreshToken.token_hash == digest))
            ).scalar_one_or_none()
            if row is None:
                raise AuthError("invalid refresh token")
            if row.revoked_at is not None:
                # Reuse of a rotated token: assume theft and revoke the whole family.
                await s.execute(
                    update(RefreshToken)
                    .where(RefreshToken.user_id == row.user_id, RefreshToken.revoked_at.is_(None))
                    .values(revoked_at=now)
                )
                await s.commit()
                await self.audit.record(None, row.user_id, "auth:refresh_reuse", row.user_id, "failure", {})
                raise AuthError("refresh token reuse detected; all sessions revoked")
            if row.expires_at < now:
                raise AuthError("refresh token expired")
            row.revoked_at = now
            user = await s.get(User, row.user_id)
            if user is None or not user.is_active:
                raise AuthError("account disabled")
        return await self._issue(user)

    async def logout(self, refresh_token: str) -> None:
        async with self.db.session() as s:
            await s.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.token_hash == hash_refresh_token(refresh_token),
                    RefreshToken.revoked_at.is_(None),
                )
                .values(revoked_at=datetime.now(UTC))
            )
