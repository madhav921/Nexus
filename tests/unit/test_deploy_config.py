"""Guards for the serverless deployment config.

An unanchored ``infrastructure`` line in .vercelignore once dropped
``nexus/infrastructure`` from the Vercel bundle and broke every request.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _ignore_patterns() -> list[str]:
    lines = (ROOT / ".vercelignore").read_text().splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]


def _is_ignored(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    for pat in patterns:
        if pat.startswith("/"):
            anchored = pat.lstrip("/").rstrip("/")
            if rel == anchored or rel.startswith(anchored + "/"):
                return True
        else:
            # gitignore semantics: an unanchored name matches at any depth
            if any(fnmatch.fnmatch(p, pat.rstrip("/")) for p in parts):
                return True
    return False


def test_vercelignore_keeps_application_package() -> None:
    patterns = _ignore_patterns()
    for path in (ROOT / "nexus").rglob("*.py"):
        rel = path.relative_to(ROOT).as_posix()
        assert not _is_ignored(rel, patterns), f"{rel} would be excluded from the Vercel bundle"
    assert not _is_ignored("api/index.py", patterns)
    assert not _is_ignored("requirements.txt", patterns)


def test_vercel_function_points_at_asgi_entrypoint() -> None:
    cfg = json.loads((ROOT / "vercel.json").read_text())
    fn = cfg["functions"]["api/index.py"]
    assert "nexus/**" in fn["includeFiles"]
    assert (ROOT / "api" / "index.py").exists()
