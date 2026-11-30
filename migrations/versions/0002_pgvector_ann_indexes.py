"""pgvector HNSW ANN indexes for knowledge chunks and historical incidents

The embedding columns are dimensionless ``vector`` so that several embedding models can coexist. HNSW needs a
fixed dimension, so each supported dimension gets a partial expression index
``(embedding::vector(N)) vector_cosine_ops WHERE vector_dims(embedding) = N``. The SQL-side retrieval in
``nexus.knowledge.base.SqlKnowledgeStore`` issues exactly this expression and predicate so the planner can use it.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-30
"""

from collections.abc import Sequence

from alembic import op

from nexus.infrastructure.db.vector_search import ANN_DIMENSIONS, ann_index_name

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("knowledge_chunks", "historical_incidents")


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in TABLES:
        for dim in ANN_DIMENSIONS:
            op.execute(
                f"CREATE INDEX IF NOT EXISTS {ann_index_name(table, dim)} ON {table} "
                f"USING hnsw ((embedding::vector({dim})) vector_cosine_ops) "
                f"WHERE vector_dims(embedding) = {dim}"
            )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in TABLES:
        for dim in ANN_DIMENSIONS:
            op.execute(f"DROP INDEX IF EXISTS {ann_index_name(table, dim)}")
