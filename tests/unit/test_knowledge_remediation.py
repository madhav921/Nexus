from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from nexus.domain.investigation import (
    ApprovalStatus,
    ConfidenceLevel,
    IncidentCategory,
    RemediationActionType,
    RootCauseHypothesis,
)
from nexus.knowledge.base import KnowledgeBase, MemoryKnowledgeStore
from nexus.knowledge.retrieval import bm25_scores, chunk_text, rrf
from nexus.knowledge.seed import seed_knowledge
from nexus.providers.local import HashingEmbedder
from nexus.remediation.service import DisabledExecutor, DockerExecutor, execute_action, plan_remediation


def test_chunking_and_bm25():
    text = "# A\n\n" + ("alpha beta. " * 200) + "\n\n# B\n\ngamma delta"
    chunks = chunk_text(text, max_chars=500)
    assert len(chunks) > 3 and all(len(c) <= 700 for c in chunks)
    scores = bm25_scores("connection pool", ["the connection pool is exhausted", "tls handshake failed"])
    assert scores[0] > scores[1] == 0
    assert list(rrf([[1, 2], [2, 1]])) and rrf([[1, 2], [2]])[2] > rrf([[1, 2], [2]])[1]


async def test_hybrid_retrieval_with_attribution_and_tenant_scope():
    kb = KnowledgeBase(MemoryKnowledgeStore(), HashingEmbedder())
    await seed_knowledge(kb, "t1")
    res = await kb.search_runbooks("t1", "QueuePool limit reached timeout acquiring connection", k=3)
    assert res[0].source.endswith("db-connection-pool-exhaustion.md") and res[0].chunk_id
    inc = await kb.search_incidents("t1", "redis connection refused cart errors", k=3)
    assert inc[0].root_cause_category == "cache_failure" and "historical_incidents/" in inc[0].source
    assert await kb.search_runbooks("t2", "connection pool", 3) == []  # other tenant sees nothing
    _, created = await kb.add_document("t1", "dup", "same text here", "doc")
    _, again = await kb.add_document("t1", "dup", "same text here", "doc")
    assert created and not again


def _hyp(
    cat: IncidentCategory, comp: str, conf: ConfidenceLevel = ConfidenceLevel.HIGH
) -> RootCauseHypothesis:
    return RootCauseHypothesis(
        hypothesis_id="h1", category=cat, component=comp, description="d", confidence=conf
    )


def test_plans_are_allowlisted_and_pending():
    plan = plan_remediation(_hyp(IncidentCategory.DB_CONNECTION_EXHAUSTION, "catalog"), ["rb#1"])
    assert [a.action_type for a in plan.actions] == [
        RemediationActionType.INCREASE_DB_POOL,
        RemediationActionType.RESTART_SERVICE,
    ]
    assert all(
        a.approval_status == ApprovalStatus.PENDING and a.preconditions and a.expected_result
        for a in plan.actions
    )
    low = plan_remediation(_hyp(IncidentCategory.MEMORY_LEAK, "x", ConfidenceLevel.LOW), [])
    assert any("confidence is low" in n for n in low.notes)
    assert plan_remediation(_hyp(IncidentCategory.UNKNOWN, "x"), []).actions == []


async def test_execution_requires_approval_and_executors_are_restricted():
    action = plan_remediation(_hyp(IncidentCategory.SERVICE_CRASH, "payment"), []).actions[0]
    with pytest.raises(PermissionError):
        await execute_action(action, DisabledExecutor(), datetime.now(UTC))
    action.approval_status = ApprovalStatus.APPROVED
    out = await execute_action(action, DisabledExecutor(), datetime.now(UTC))
    assert out.execution_status.value == "failed" and "disabled" in out.execution_output
    ok, msg = await DockerExecutor(["cart"]).execute(action, datetime.now(UTC) - timedelta(seconds=1))
    assert not ok and "not in NEXUS_DOCKER_ALLOWED_CONTAINERS" in msg


def test_action_ids_are_scoped_per_investigation():
    h = _hyp(IncidentCategory.SERVICE_CRASH, "payment")
    a = plan_remediation(h, [], "inv-a").actions[0].action_id
    b = plan_remediation(h, [], "inv-b").actions[0].action_id
    assert a != b and a == plan_remediation(h, [], "inv-a").actions[0].action_id


class _DbSideStore(MemoryKnowledgeStore):
    """Pretends the database computed similarity: only the ids it returns get a semantic score."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[str, int]] = []

    async def semantic_candidates(self, kind, tenant_id, model, query_vector, limit, include_admin=False):  # type: ignore[no-untyped-def]
        self.calls.append((kind, limit))
        rows = await (
            self.chunk_rows(tenant_id, model, include_admin)
            if kind == "chunks"
            else self.incident_rows(tenant_id, model)
        )
        target = next(r for r in rows if r.meta.get("title") == "Pool exhaustion")
        return {target.id: 0.99}


async def test_hybrid_uses_database_side_semantic_scores_when_available():
    store = _DbSideStore()
    kb = KnowledgeBase(store, HashingEmbedder())
    await kb.add_document("t1", "Pool exhaustion", "unrelated words entirely", "runbook")
    await kb.add_document("t1", "Other", "nothing to see", "runbook")
    res = await kb.search_runbooks("t1", "zzz-no-keyword-overlap", k=2)
    assert store.calls == [("chunks", 200)]
    assert res[0].title == "Pool exhaustion" and res[0].semantic_score == 0.99
    assert next(r for r in res if r.title == "Other").semantic_score == 0.0
