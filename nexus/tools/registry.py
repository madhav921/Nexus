"""Typed tool registry shared by the LangGraph agents and the MCP server.

Every call is: input-validated -> authorised -> budget-checked -> executed with a timeout -> output-validated
-> audit-logged. There is no shell, raw SQL or arbitrary HTTP tool.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError

from nexus.observability.tracing import set_attrs, tracer

log = logging.getLogger(__name__)

ROLE_RANK = {"viewer": 0, "user": 1, "admin": 2}


class ToolError(Exception):
    def __init__(self, tool: str, message: str, code: str = "tool_error") -> None:
        super().__init__(f"{tool}: {message}")
        self.tool = tool
        self.code = code


class AuditSink(Protocol):
    async def record(
        self,
        tenant_id: str | None,
        actor: str,
        action: str,
        resource: str | None,
        outcome: str,
        details: dict[str, Any],
    ) -> None: ...


class MemoryAudit:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    async def record(
        self,
        tenant_id: str | None,
        actor: str,
        action: str,
        resource: str | None,
        outcome: str,
        details: dict[str, Any],
    ) -> None:
        self.entries.append(
            {
                "tenant_id": tenant_id,
                "actor": actor,
                "action": action,
                "resource": resource,
                "outcome": outcome,
                "details": details,
            }
        )


@dataclass
class ToolBudget:
    max_calls: int
    calls: int = 0

    def consume(self, tool: str) -> None:
        if self.calls >= self.max_calls:
            raise ToolError(tool, f"tool-call budget of {self.max_calls} exhausted", code="budget_exhausted")
        self.calls += 1


@dataclass
class ToolContext:
    tenant_id: str
    actor: str
    role: str
    deps: Any  # ToolDeps (kept generic to avoid an import cycle)
    budget: ToolBudget
    investigation_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


Handler = Callable[[ToolContext, Any], Awaitable[BaseModel]]


@dataclass
class ToolSpec:
    name: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    handler: Handler
    min_role: str = "viewer"
    read_only: bool = True
    timeout_s: float = 20.0


class ToolRegistry:
    def __init__(self, audit: AuditSink) -> None:
        self.tools: dict[str, ToolSpec] = {}
        self.audit = audit

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self.tools:
            raise ValueError(f"duplicate tool {spec.name}")
        self.tools[spec.name] = spec

    def definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_model.model_json_schema(),
                "read_only": t.read_only,
            }
            for t in self.tools.values()
        ]

    async def call(self, name: str, args: dict[str, Any] | BaseModel, ctx: ToolContext) -> BaseModel:
        spec = self.tools.get(name)
        if spec is None:
            raise ToolError(name, "unknown tool", code="unknown_tool")
        t0 = time.perf_counter()
        outcome, err = "success", None
        span_cm = tracer.start_as_current_span(f"tool {name}")
        span = span_cm.__enter__()
        set_attrs(
            span,
            {
                "nexus.tool": name,
                "nexus.tenant": ctx.tenant_id,
                "nexus.investigation": ctx.investigation_id,
                "nexus.read_only": spec.read_only,
            },
        )
        try:
            payload = (
                args
                if isinstance(args, spec.input_model)
                else spec.input_model.model_validate(
                    args.model_dump() if isinstance(args, BaseModel) else args
                )
            )
            if ROLE_RANK.get(ctx.role, -1) < ROLE_RANK[spec.min_role]:
                raise ToolError(name, f"role '{ctx.role}' may not call this tool", code="forbidden")
            ctx.budget.consume(name)
            result = await asyncio.wait_for(spec.handler(ctx, payload), timeout=spec.timeout_s)
            return spec.output_model.model_validate(result.model_dump())
        except ValidationError as exc:
            outcome, err = "invalid", str(exc)[:500]
            raise ToolError(name, f"invalid arguments or output: {err}", code="validation") from exc
        except TimeoutError as exc:
            outcome, err = "timeout", f"exceeded {spec.timeout_s}s"
            raise ToolError(name, err, code="timeout") from exc
        except ToolError as exc:
            outcome, err = exc.code, str(exc)
            raise
        except Exception as exc:  # surfaced as a ToolError; the original is logged, never swallowed
            outcome, err = "error", f"{type(exc).__name__}: {exc}"[:500]
            log.exception("tool %s failed", name)
            # The caller (and through it the UI/report) only sees the exception type; driver messages
            # can carry infrastructure detail. The full text is in the server log and the audit record.
            raise ToolError(name, f"internal error ({type(exc).__name__})", code="error") from exc
        finally:
            set_attrs(span, {"nexus.outcome": outcome, "nexus.error": err})
            span_cm.__exit__(None, None, None)
            await self.audit.record(
                ctx.tenant_id,
                ctx.actor,
                f"tool:{name}",
                ctx.investigation_id,
                outcome,
                {
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "error": err,
                    "args": _summarize_args(args),
                },
            )


def _summarize_args(args: Any) -> dict[str, Any]:
    data = args.model_dump(mode="json") if isinstance(args, BaseModel) else dict(args)
    return {k: (v if not isinstance(v, str) or len(v) < 200 else v[:200] + "…") for k, v in data.items()}
