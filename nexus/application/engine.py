"""Investigation engine: wires the LangGraph workflow to tools, models, checkpointing and executors."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from nexus.config import Settings
from nexus.domain.investigation import IncidentContext
from nexus.domain.ports import TelemetryGateway
from nexus.knowledge.base import KnowledgeBase
from nexus.orchestration.graph import build_graph
from nexus.orchestration.state import InvestigationRuntime, PostActionFn, ProgressFn, _noop_progress
from nexus.providers.registry import ModelRegistry
from nexus.remediation.service import ActionExecutor, DisabledExecutor, plan_remediation, verify_recovery
from nexus.security.redaction import Redactor
from nexus.tools.diagnostics import ToolDeps, build_registry
from nexus.tools.registry import AuditSink, MemoryAudit, ToolBudget, ToolContext


class InvestigationEngine:
    def __init__(
        self,
        settings: Settings,
        gateway: TelemetryGateway,
        knowledge: KnowledgeBase | None,
        models: ModelRegistry,
        audit: AuditSink | None = None,
        executor: ActionExecutor | None = None,
        checkpointer: BaseCheckpointSaver | None = None,
        static_topology: list[tuple[str, str]] | None = None,
        create_incident: Any = None,
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.knowledge = knowledge
        self.models = models
        self.audit = audit or MemoryAudit()
        self.executor = executor or DisabledExecutor()
        self.static_topology = static_topology or []
        self.create_incident = create_incident
        self.tools = build_registry(self.audit)
        self.graph: Any = build_graph().compile(checkpointer=checkpointer or InMemorySaver())

    def runtime(
        self,
        tenant_id: str,
        actor: str,
        role: str,
        investigation_id: str,
        progress: ProgressFn | None = None,
        post_action: PostActionFn | None = None,
        auto_approve: bool = False,
        clock: Callable[[], datetime] | None = None,
        executor: ActionExecutor | None = None,
    ) -> InvestigationRuntime:
        deps = ToolDeps(
            gateway=self.gateway,
            knowledge=self.knowledge,
            static_topology=self.static_topology,
            plan_remediation=plan_remediation,
            verify=verify_recovery,
            create_incident=self.create_incident,
            max_trace_spans=self.settings.max_trace_spans,
            call_path_analysis=self.settings.call_path_analysis,
        )
        ctx = ToolContext(
            tenant_id=tenant_id,
            actor=actor,
            role=role,
            deps=deps,
            budget=ToolBudget(self.settings.max_tool_calls),
            investigation_id=investigation_id,
        )
        return InvestigationRuntime(
            settings=self.settings,
            tools=self.tools,
            tool_ctx=ctx,
            models=self.models,
            executor=executor or self.executor,
            redactor=Redactor(
                redact_ips=self.settings.redact_ip_addresses, enabled=self.settings.redact_before_llm
            ),
            progress=progress or _noop_progress,
            post_action=post_action,
            auto_approve=auto_approve,
            deadline=time.monotonic() + self.settings.investigation_deadline_seconds,
            clock=clock or (lambda: datetime.now(UTC)),
        )

    @staticmethod
    def config(investigation_id: str) -> RunnableConfig:
        return {"configurable": {"thread_id": investigation_id}, "recursion_limit": 60}

    async def start(
        self, incident: IncidentContext, rt: InvestigationRuntime, investigation_id: str
    ) -> dict[str, Any]:
        state = {"incident": incident.model_dump(mode="json")}
        return dict(await self.graph.ainvoke(state, self.config(investigation_id), context=rt))

    async def resume(
        self, investigation_id: str, rt: InvestigationRuntime, value: Any = None
    ) -> dict[str, Any]:
        """Resume after a human-approval interrupt (value = decisions) or after a crash (value=None)."""
        cfg = self.config(investigation_id)
        if value is not None:
            return dict(await self.graph.ainvoke(Command(resume=value), cfg, context=rt))
        return dict(await self.graph.ainvoke(None, cfg, context=rt))

    async def snapshot(self, investigation_id: str) -> dict[str, Any]:
        snap = await self.graph.aget_state(self.config(investigation_id))
        return {
            "values": dict(snap.values or {}),
            "next": list(snap.next or []),
            "interrupts": [i.value for t in (snap.tasks or []) for i in (t.interrupts or [])],
        }
