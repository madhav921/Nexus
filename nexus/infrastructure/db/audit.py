"""Database-backed audit sink for tool calls, approvals and authentication events."""

from __future__ import annotations

from typing import Any

from nexus.infrastructure.db.models import AuditLog
from nexus.infrastructure.db.session import Database
from nexus.security.redaction import Redactor


class DbAudit:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.redactor = Redactor()

    async def record(
        self,
        tenant_id: str | None,
        actor: str,
        action: str,
        resource: str | None,
        outcome: str,
        details: dict[str, Any],
    ) -> None:
        async with self.db.session() as s:
            s.add(
                AuditLog(
                    tenant_id=tenant_id,
                    actor=actor[:100],
                    action=action[:100],
                    resource=(resource or "")[:200] or None,
                    outcome=outcome[:20],
                    details=self.redactor.obj(_jsonable(details)),
                )
            )


def _jsonable(v: Any) -> Any:
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, list | tuple):
        return [_jsonable(x) for x in v]
    if isinstance(v, str | int | float | bool) or v is None:
        return v
    return str(v)
