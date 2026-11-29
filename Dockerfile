# syntax=docker/dockerfile:1.7
# ---- frontend build
FROM node:22-alpine AS frontend
WORKDIR /fe
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- python dependencies
FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN python -m venv /venv
COPY pyproject.toml README.md ./
COPY nexus ./nexus
RUN /venv/bin/pip install --upgrade pip setuptools && /venv/bin/pip install .

# ---- runtime (non-root)
FROM python:3.12-slim AS runtime
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 NEXUS_LOG_JSON=true
RUN groupadd --system nexus && useradd --system --gid nexus --home /app --shell /usr/sbin/nologin nexus \
    && apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip setuptools \
    && rm -f /usr/local/lib/python3.12/ensurepip/_bundled/setuptools-*.whl
WORKDIR /app
COPY --from=builder /venv /venv
COPY --chown=nexus:nexus nexus ./nexus
COPY --chown=nexus:nexus migrations ./migrations
COPY --chown=nexus:nexus alembic.ini pyproject.toml ./
COPY --chown=nexus:nexus scripts ./scripts
COPY --chown=nexus:nexus examples ./examples
COPY --from=frontend --chown=nexus:nexus /fe/dist ./frontend/dist
RUN mkdir -p /app/data && chown nexus:nexus /app/data
USER nexus
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 CMD curl -fsS http://localhost:8000/health || exit 1
CMD ["sh", "-c", "alembic upgrade head && uvicorn nexus.api.main:create_app --factory --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
