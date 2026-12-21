# Security design

## Identity and access
- Passwords: Argon2id (argon2-cffi defaults), minimum 12 chars with 3 character classes; constant-time comparison
  against a dummy hash for unknown users; identical error for wrong user/password.
- Access tokens: HS256 JWT, 15 min, claims `sub`, `tid`, `role`, `type=access`, required `exp`; algorithm pinned.
- Refresh tokens: 48-byte random, stored as SHA-256, rotated on every use; reuse of a rotated token revokes all of
  the user's sessions; logout revokes. The UI keeps access tokens in memory and refresh tokens in sessionStorage,
  with single-flight rotation.
- RBAC: viewer (read), user (ingest, incidents, investigations), admin (users, approvals, evaluations, admin docs).
- Tenant isolation: every query filters by the principal's tenant; tests verify cross-tenant reads return 404.
- Self-registration creates a new isolated tenant; disable with `NEXUS_ALLOW_REGISTRATION=false`.

## Application hardening
ORM-only queries with bound parameters (LIKE wildcards escaped), Pydantic validation on every input and tool
argument, safe error bodies with request IDs, CORS allowlist, CSP (scripts `'self'` only; inline *styles* allowed because the TradingView charting library sets element styles)/HSTS/nosniff/frame-deny headers, body limits
(2 MB, 25 MB for uploads, streamed-byte counting), upload name/extension allowlist and binary rejection (content is
parsed in memory, never written using the client-supplied name), per-IP rate limits (strict on login/register),
`/docs` disabled in production, production refuses SQLite or short secrets.

## AI-specific
- Untrusted data: telemetry and retrieved documents are wrapped in nonce-delimited blocks; injection-like text is
  flagged; the system guard forbids following embedded instructions.
- Restricted capabilities: no shell/SQL/HTTP tools; read-only by default; tool budgets and timeouts; remediation
  limited to an allowlist and executed only after admin approval, by an executor that is itself allowlisted.
- Output validation: schema-validated LLM output; fabricated evidence IDs dropped and reported.
- Redaction (`nexus/security/redaction.py`): private keys, JWTs, bearer tokens, AWS/OpenAI/GitHub/Slack/Google keys,
  `password=`-style secrets, credentials in URLs, emails, Luhn-valid card numbers, optionally IPs — applied before
  LLM calls, to MCP outputs and to audit details.
- Audit: logins, registrations, user creation, every tool call (args summarised), approvals/rejections, cancellations.

## Infrastructure
Non-root container, healthchecks, only API and Grafana published and bound to localhost, no default passwords
(compose refuses to start without them), `.env` git-ignored, OpenSearch security plugin disabled only on the
internal network (enable it if you expose OpenSearch), Redis protected mode.

## Verification
`tests/security/` covers authentication, token tampering/forgery, refresh reuse, RBAC, tenant isolation, rate limits,
size limits, upload validation, SQL-injection-shaped inputs, safe errors, redaction, prompt injection, tool
authorization/validation/budgets and LLM evidence fabrication. CI adds pip-audit, npm audit, gitleaks, bandit and Trivy.

## orjson (Dec 2026)

orjson up to 3.13.0 has unpatched advisories disclosed by Trail of Bits on 10 Dec 2026 (PYSEC-2026-4403..4406).
Nexus never used it directly, and since langgraph 1.3.5 / langsmith 0.18 it is no longer installed at all.
CI's pip-audit fails if a dependency reintroduces it, and `tests/security/test_orjson_exposure.py` fails if
Nexus code imports it.
