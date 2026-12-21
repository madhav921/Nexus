"""orjson <= 3.13.0 has unpatched memory-safety / parser-differential advisories (Trail of Bits, Dec 2026).

Since langgraph 1.3 / langsmith 0.18 it is no longer in Nexus's dependency tree; pip-audit in CI flags it if
a dependency brings it back. This test keeps Nexus's own code from adopting it.
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_nexus_code_never_imports_orjson():
    offenders = [
        str(p.relative_to(ROOT))
        for d in ("nexus", "api", "scripts")
        for p in (ROOT / d).rglob("*.py")
        if re.search(r"^\s*(import|from)\s+orjson\b", p.read_text(), re.M)
    ]
    assert offenders == [], f"orjson has unpatched CVEs; use json/pydantic instead: {offenders}"
