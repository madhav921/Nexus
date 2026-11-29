"""Service dependency graph built from observed traces and declared topology."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable


class ServiceGraph:
    """Directed graph: edge A -> B means A DEPENDS_ON (calls) B."""

    def __init__(self, edges: Iterable[tuple[str, str]] = ()) -> None:
        self.down: dict[str, set[str]] = defaultdict(set)
        self.up: dict[str, set[str]] = defaultdict(set)
        for a, b in edges:
            self.add(a, b)

    def add(self, caller: str, callee: str) -> None:
        if caller == callee:
            return
        self.down[caller].add(callee)
        self.up[callee].add(caller)

    @property
    def nodes(self) -> set[str]:
        return set(self.down) | set(self.up)

    def dependencies(self, service: str) -> set[str]:
        return self._walk(service, self.down)

    def dependents(self, service: str) -> set[str]:
        return self._walk(service, self.up)

    def depends_on(self, a: str, b: str) -> bool:
        return b in self.dependencies(a)

    @staticmethod
    def _walk(start: str, adj: dict[str, set[str]]) -> set[str]:
        seen: set[str] = set()
        q = deque([start])
        while q:
            n = q.popleft()
            for m in adj.get(n, ()):
                if m not in seen:
                    seen.add(m)
                    q.append(m)
        seen.discard(start)
        return seen

    def most_upstream_failure(self, failing: set[str]) -> list[str]:
        """Failing services that have no failing dependency — candidates for initiating failure."""
        return sorted(s for s in failing if not (self.dependencies(s) & failing))

    def to_dict(self) -> dict[str, list[str]]:
        return {k: sorted(v) for k, v in sorted(self.down.items())}
