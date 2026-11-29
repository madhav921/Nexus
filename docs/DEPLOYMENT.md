# Deployment

## Profiles
| File / profile | Adds |
|---|---|
| `docker-compose.yml` | API+UI, Celery worker, Postgres+pgvector, Redis, OTel Collector, OpenSearch, Prometheus, Tempo, Loki, Fluent Bit, Grafana |
| `--profile langfuse` | Langfuse (set `NEXUS_LANGFUSE_*` to export agent traces via OTLP) |
| `-f docker-compose.kafka.yml` | Kafka (KRaft) + Nexus Kafka consumer |
| `-f docker-compose.demo.yml` | switches Nexus to live telemetry for the Astronomy Shop (`scripts/astronomy_shop.sh up`) |

## First start
```bash
cp .env.example .env    # set NEXUS_JWT_SECRET, POSTGRES_PASSWORD, GRAFANA_ADMIN_PASSWORD
docker compose up --build -d
docker compose exec api nexus create-admin --email you@company.com --seed
```
Migrations run automatically on API start (`alembic upgrade head`). Data lives in named volumes; `docker compose down`
keeps them, `down -v` deletes them.

## Production checklist
- `NEXUS_ENVIRONMENT=production` (disables `/docs`, enforces PostgreSQL and a ≥32-char secret, enables HSTS).
- `NEXUS_ALLOW_REGISTRATION=false` after creating the admin; create users via `POST /api/v1/users`.
- Terminate TLS at a reverse proxy; set `FORWARDED_ALLOW_IPS` to the proxy and restrict `NEXUS_CORS_ORIGINS`.
- Managed PostgreSQL with pgvector and backups; Redis with auth/TLS (`rediss://`).
- Keep OpenSearch/Prometheus/Tempo/Loki private, or enable their auth before exposing them.
- `NEXUS_REMEDIATION_EXECUTOR=disabled` (recommendations only) or `docker` with an explicit container allowlist.
- Configure LLM keys via your secret store; keep `NEXUS_REDACT_BEFORE_LLM=true`.
- Scale workers horizontally (`docker compose up --scale worker=4`); the API is stateless apart from inline mode.

## Releases
Tag `vX.Y.Z` → `docker-publish.yml` builds and pushes `ghcr.io/madhav921/nexus:{X.Y.Z, X.Y, sha}`. No workflow
deploys automatically; add a GitHub environment with required reviewers before wiring a deploy job.

## Verification status
The compose files are validated with `docker compose config`. Image builds and the full stack run in GitHub Actions
(`security.yml` container job); they could not be executed in the original build environment because Docker Hub was
unreachable there. Lite mode, PostgreSQL+pgvector, Redis and Celery paths were run locally.
