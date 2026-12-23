"""Centralised configuration. All values come from environment variables (prefix NEXUS_) or .env."""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class TaskBackend(StrEnum):
    INLINE = "inline"  # asyncio tasks inside the API process (lite mode, no Redis needed)
    CELERY = "celery"
    SYNC = "sync"  # run inside the request (serverless platforms that freeze after the response)


class TelemetryBackend(StrEnum):
    SQL = "sql"  # telemetry stored in the Nexus database (local / lite / demo mode)
    LIVE = "live"  # OpenSearch (logs), Prometheus (metrics), Tempo (traces)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXUS_", env_file=".env", extra="ignore")

    environment: Environment = Environment.DEVELOPMENT
    app_name: str = "Nexus"
    log_level: str = "INFO"
    log_json: bool = True

    # Database / cache
    database_url: str = "sqlite+aiosqlite:///./nexus.db"
    redis_url: str | None = None
    db_pool_size: int = 10
    db_max_overflow: int = 20
    # Bound every wait on an unreachable database: one connection attempt, and how long a request (or
    # process start) waits for the services before answering 503 / serving the static UI.
    db_connect_timeout_seconds: float = 5.0
    startup_wait_seconds: float = 6.0
    checkpoint_url: str | None = None  # defaults to a sqlite file / database_url (postgres)
    # "transaction" for PgBouncer/Supavisor transaction pooling (serverless): no client-side pool, no
    # server-side prepared statements, no session-level locks. "auto" detects Supabase's port 6543.
    db_pooler: Literal["none", "transaction", "auto"] = "auto"

    # Security
    jwt_secret: SecretStr = SecretStr("")
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    allow_registration: bool = True
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"]
    )
    max_request_bytes: int = 2 * 1024 * 1024
    max_upload_bytes: int = 25 * 1024 * 1024
    upload_dir: str = "./data/uploads"
    reports_dir: str = "./reports"  # evaluation runs write benchmark.json/.md here
    auth_rate_limit_per_minute: int = 20
    # Header carrying the real client IP, set (and overwritten) by a trusted edge, e.g. "x-real-ip" on
    # Vercel or "x-forwarded-for" behind your own proxy. Unset: use the socket peer (never trust headers).
    client_ip_header: str | None = None
    # Account lockout that also holds across serverless instances (counts failures in the audit log).
    login_max_failures: int = 10
    login_lockout_minutes: int = 15
    # Demo environment guard rails (each demo run writes ~20k telemetry rows)
    demo_daily_limit: int = 25
    demo_retention_days: int = 7
    api_rate_limit_per_minute: int = 600

    # Tasks
    task_backend: TaskBackend = TaskBackend.INLINE
    investigation_deadline_seconds: int = 300

    # Telemetry backends
    telemetry_backend: TelemetryBackend = TelemetryBackend.SQL
    opensearch_url: str | None = None
    opensearch_index: str = "nexus-logs-*"
    opensearch_username: str | None = None
    opensearch_password: SecretStr | None = None
    prometheus_url: str | None = None
    tempo_url: str | None = None
    loki_url: str | None = None
    kafka_bootstrap: str | None = None
    github_token: SecretStr | None = None
    github_repos: list[str] = Field(default_factory=list)

    # Declared service topology: "astronomy-shop" (bundled), "none", or a path to a JSON list of [caller, callee].
    # Edges observed in traces are always added on top of this.
    static_topology: str = "astronomy-shop"

    # Optional second-stage reranker for knowledge retrieval: none | lexical | tei:<url>
    reranker: str = "none"

    # Agent budgets
    max_investigation_iterations: int = 2
    max_tool_calls: int = 60
    tool_timeout_seconds: float = 20.0
    max_evidence_items_per_agent: int = 25
    # Spans read per window by trace analysis. Larger windows are sampled evenly over time.
    max_trace_spans: int = 4000
    # Compare both ends of every call (link delay, self time, unanswered calls); needs OTel span kinds.
    call_path_analysis: bool = True
    llm_token_budget: int = 60_000

    # LLM providers. Format "<provider>:<model>", e.g. "openai:gpt-4.1-mini", "anthropic:claude-sonnet-4-5",
    # "gemini:gemini-2.5-flash", "ollama:llama3.1". Empty => deterministic mode (no LLM).
    investigation_model: str = ""
    classification_model: str = ""
    embedding_model: str = "local:hashing-384"
    fallback_models: list[str] = Field(default_factory=list)
    llm_temperature: float = 0.1
    llm_max_tokens: int = 2000
    llm_timeout_seconds: float = 60.0
    llm_max_retries: int = 3
    llm_requests_per_minute: int = 60
    openai_api_key: SecretStr | None = None
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_api_key: SecretStr | None = None
    anthropic_base_url: str = "https://api.anthropic.com"
    gemini_api_key: SecretStr | None = None
    gemini_base_url: str = "https://generativelanguage.googleapis.com"
    ollama_base_url: str = "http://localhost:11434"
    redact_before_llm: bool = True
    redact_ip_addresses: bool = False

    # Remediation
    remediation_executor: str = "simulation"  # simulation | docker | disabled
    docker_allowed_containers: list[str] = Field(default_factory=list)

    # Observability
    otel_exporter_endpoint: str | None = None
    langfuse_host: str | None = None
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None

    @model_validator(mode="after")
    def _check_production(self) -> Settings:
        secret = self.jwt_secret.get_secret_value()
        if self.environment == Environment.PRODUCTION:
            if len(secret) < 32:
                raise ValueError("NEXUS_JWT_SECRET must be set to at least 32 characters in production")
            if self.database_url.startswith("sqlite"):
                raise ValueError(
                    "SQLite is not supported in production; set NEXUS_DATABASE_URL to PostgreSQL"
                )
        return self

    @property
    def transaction_pooler(self) -> bool:
        if self.is_sqlite or self.db_pooler == "none":
            return False
        if self.db_pooler == "transaction":
            return True
        return ":6543/" in self.database_url

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def deterministic_mode(self) -> bool:
        return not self.investigation_model


@lru_cache
def get_settings() -> Settings:
    return Settings()
