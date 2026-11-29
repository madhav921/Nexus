"""Generic failure-signature library: maps log templates onto machine-readable evidence tags.

These are broad patterns drawn from common runtimes (JVM, Go, Python, Node, Postgres, Redis, Kafka),
not strings tied to the simulator.
"""

from __future__ import annotations

import re

SIGNATURES: dict[str, re.Pattern[str]] = {
    "db_pool": re.compile(
        r"connection pool|pool (?:is )?exhausted|QueuePool limit|HikariPool.*(?:timeout|not available)|"
        r"too many (?:connections|clients)|remaining connection slots|timeout (?:waiting|acquiring).{0,30}connection|"
        r"could not (?:obtain|acquire|get) (?:a )?(?:database |db |jdbc )?connection|max_connections",
        re.I,
    ),
    "conn_refused": re.compile(
        r"connection refused|ECONNREFUSED|no route to host|connection reset by peer|"
        r"code = Unavailable|service unavailable|\b503\b",
        re.I,
    ),
    "timeout": re.compile(r"timed? ?out|deadline exceeded|DEADLINE_EXCEEDED|\b504\b|read timeout", re.I),
    "oom": re.compile(
        r"OutOfMemory|out of memory|OOMKilled|exit code 137|Cannot allocate memory|MemoryError|"
        r"heap space|GC overhead",
        re.I,
    ),
    "crash": re.compile(
        r"segmentation fault|SIGSEGV|panic:|fatal error:|core dumped|exited with code|"
        r"CrashLoopBackOff|back-off|restarting|process exited",
        re.I,
    ),
    "cache": re.compile(
        r"(?:redis|valkey|memcached?|cache).{0,60}(?:error|refused|timeout|unavailable|READONLY|LOADING)",
        re.I,
    ),
    "queue": re.compile(
        r"consumer (?:group )?.{0,40}lag|rebalanc|offset commit failed|queue (?:full|backlog)|"
        r"kafka.{0,40}(?:timeout|unavailable|lag)",
        re.I,
    ),
    "config": re.compile(
        r"invalid config|configuration error|invalid configuration|missing (?:required )?"
        r"(?:env|environment variable|config|setting)|unknown (?:property|option)|failed to (?:parse|load) config",
        re.I,
    ),
    "saturation": re.compile(
        r"pool saturated|queue depth|thread pool (?:exhausted|full)|rejected execution|"
        r"too many requests|throttl",
        re.I,
    ),
    "null_ref": re.compile(
        r"NullPointerException|nil pointer|NoneType|undefined is not|TypeError|AttributeError", re.I
    ),
    "auth_failure": re.compile(
        r"authentication failed|invalid (?:password|credentials)|login failed|unauthori[sz]ed", re.I
    ),
}


def tags_for(text: str) -> set[str]:
    return {name for name, pattern in SIGNATURES.items() if pattern.search(text)}


_DEP_RE = re.compile(
    r"(?:desc = |calling |call to |dial tcp |connect to |upstream )([a-z][a-z0-9-]{2,40})[:\s]"
)


def referenced_dependency(text: str, known: set[str]) -> str | None:
    """Return a known service named as the failing dependency in an error message, if any."""
    for m in _DEP_RE.finditer(text):
        name = m.group(1)
        if name in known:
            return name
    return None
