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
    # A catch-all rewrite to /api/index makes the app see every request as that path (SPA served
    # for /ready, /api/...). The FastAPI preset routes all paths to the entrypoint by itself.
    assert not any(r.get("destination") == "/api/index" for r in cfg.get("rewrites", []))
    import tomllib

    py = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert py["tool"]["vercel"]["entrypoint"] == "api.index:app"


def test_startup_error_summary_redacts_credentials() -> None:
    from nexus.api.main import describe_startup_error

    try:
        try:
            raise OSError("connect to postgresql+asyncpg://user:s3cret@db.example:5432/x refused")
        except OSError as inner:
            raise RuntimeError("init failed") from inner
    except RuntimeError as exc:
        text = describe_startup_error(exc)
    assert "s3cret" not in text
    assert "RuntimeError: init failed" in text
    assert "caused by OSError" in text


def test_cdn_served_ui_keeps_the_security_headers() -> None:
    """The home page is copied to public/ and served by the CDN, bypassing the ASGI header middleware."""
    from nexus.api.middleware import SECURITY_HEADERS

    cfg = json.loads((ROOT / "vercel.json").read_text())
    assert "../public" in cfg["buildCommand"]
    want = {k.decode(): v.decode() for k, v in SECURITY_HEADERS if k != b"cache-control"}
    for source in ("/", "/assets/(.*)"):
        got = {
            h["key"]: h["value"] for h in next(r for r in cfg["headers"] if r["source"] == source)["headers"]
        }
        assert want.items() <= got.items(), source


def test_bundled_sample_is_complete() -> None:
    sample = json.loads((ROOT / "frontend/src/sample/investigation.json").read_text())
    known = {e["evidence_id"] for e in sample["evidence"]}
    cited = {e for h in sample["report"]["hypotheses"] for e in h["supporting_evidence"]}
    assert cited and cited <= known
    assert sample["report"]["top_hypothesis"]["category"] == "db_connection_exhaustion"
