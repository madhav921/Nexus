# Contributing (developer guide)

```bash
python3.12 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
(cd frontend && npm ci)
ruff check nexus tests scripts && ruff format --check nexus tests scripts && mypy nexus && pytest -q
(cd frontend && npm run lint && npm run build)
```
Postgres integration tests run when `NEXUS_TEST_POSTGRES_URL` is set. UI screenshots:
`pip install -e ".[browser]" && python scripts/ui_screenshots.py --chrome /path/to/chrome` against a running server.

Guidelines: keep business logic out of routers; new telemetry sources implement `IngestionSource`; new agent
capabilities are new typed tools in `nexus/tools/diagnostics.py`; new root-cause categories are new `Rule`s with
both support and contradiction clauses plus simulator scenarios; never fabricate evidence IDs or benchmark numbers;
conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`).
