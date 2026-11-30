"""SQL-side cosine similarity on PostgreSQL + pgvector.

Embedding columns are dimensionless ``vector`` (several embedding models may coexist), so the HNSW indexes
created by migration 0002 are partial expression indexes per dimension. Queries built here use the same
``embedding::vector(N)`` expression and ``vector_dims(embedding) = N`` predicate so the planner can pick the
ANN index; for other dimensions the query falls back to an exact scan, still computed in SQL.
"""

from __future__ import annotations

from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import ColumnElement, Float, bindparam, cast, func, literal_column

# Dimensions that get an HNSW index (pgvector HNSW supports up to 2000 dims for ``vector``).
ANN_DIMENSIONS: tuple[int, ...] = (384, 768, 1024, 1536)


def ann_index_name(table: str, dim: int) -> str:
    return f"ix_{table}_emb_ann_{dim}"


def is_ann_index(name: str | None) -> bool:
    """Used by Alembic autogenerate to ignore the hand-written partial expression indexes."""
    return bool(name) and "_emb_ann_" in str(name)


def cosine_distance(column: Any, query: list[float]) -> tuple[ColumnElement[float], ColumnElement[bool]]:
    """Return ``(distance expression, dimension predicate)`` for ``column <=> query``.

    The dimension is inlined as a literal (not a bind parameter) so the partial index predicate can be proven
    for prepared statements too.
    """
    dim = len(query)
    if dim <= 0:
        raise ValueError("query vector must not be empty")
    q = bindparam("query_vector", [float(x) for x in query], type_=Vector(dim))
    predicate = func.vector_dims(column) == literal_column(str(int(dim)))
    if dim in ANN_DIMENSIONS:
        expr = cast(column, Vector(dim)).op("<=>", return_type=Float)(q)
    else:
        expr = column.op("<=>", return_type=Float)(q)
    return expr, predicate
