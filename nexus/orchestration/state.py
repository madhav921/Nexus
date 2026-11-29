"""Shared investigation state (JSON-serialisable for checkpointing) and the runtime context injected into nodes."""

from __future__ import annotations

import operator
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, TypedDict

from pydantic import BaseModel

from nexus.config import Settings
from nexus.domain.investigation import RemediationAction, TelemetryEvidence
from nexus.providers.registry import ModelRegistry
from nexus.remediation.service import ActionExecutor
from nexus.security.redaction import Redactor
from nexus.tools.registry import ToolContext, ToolError, ToolRegistry


def merge_dicts(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    return {**(a or {}), **(b or {})}


class InvestigationState(TypedDict, total=False):
    incident: dict[str, Any]
    plan: dict[str, Any]
    evidence: Annotated[dict[str, dict[str, Any]], merge_dicts]
    agent_reports: Annotated[list[dict[str, Any]], operator.add]
    errors: Annotated[list[str], operator.add]
    llm_notes: Annotated[list[str], operator.add]
    known_services: list[str]
    topology: dict[str, list[str]]
    onset: str | None
    hypotheses: list[dict[str, Any]]
    evaluations: list[dict[str, Any]]
    similar_incidents: list[dict[str, Any]]
    iteration: int
    scope_services: list[str]
    report: dict[str, Any]
    remediation: dict[str, Any]
    decisions: dict[str, str]
    verification: dict[str, Any]
    status: str


ProgressFn = Callable[[str, str, dict[str, Any]], Awaitable[None]]
PostActionFn = Callable[[list[RemediationAction], datetime], Awaitable[tuple[datetime, datetime] | None]]


async def _noop_progress(stage: str, message: str, payload: dict[str, Any]) -> None:
    return None


@dataclass
class InvestigationRuntime:
    settings: Settings
    tools: ToolRegistry
    tool_ctx: ToolContext
    models: ModelRegistry
    executor: ActionExecutor
    redactor: Redactor = field(default_factory=Redactor)
    progress: ProgressFn = _noop_progress
    post_action: PostActionFn | None = None
    auto_approve: bool = False  # benchmarks only — never set from the API
    deadline: float = field(default_factory=lambda: time.monotonic() + 300)
    clock: Callable[[], datetime] = field(default_factory=lambda: (lambda: datetime.now(UTC)))

    def time_left(self) -> float:
        return self.deadline - time.monotonic()

    async def tool(self, name: str, args: dict[str, Any], agent: str) -> BaseModel:
        if self.time_left() <= 0:
            raise ToolError(name, "investigation deadline exceeded", code="deadline")
        await self.progress(agent, f"calling {name}", {"tool": name})
        return await self.tools.call(name, args, self.tool_ctx)


def ev_dump(items: list[TelemetryEvidence]) -> dict[str, dict[str, Any]]:
    return {e.evidence_id: e.model_dump(mode="json") for e in items}


def ev_load(state: InvestigationState) -> dict[str, TelemetryEvidence]:
    return {k: TelemetryEvidence.model_validate(v) for k, v in (state.get("evidence") or {}).items()}
