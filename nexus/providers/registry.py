"""Model registry: builds providers from configuration, adds retries, rate limiting, fallback, usage tracking
and schema-validated structured output on top of any adapter."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from nexus.config import Environment, Settings
from nexus.observability.tracing import set_attrs, tracer
from nexus.providers.adapters import (
    AnthropicProvider,
    GeminiProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
)
from nexus.providers.interfaces import (
    ChatMessage,
    ChatProvider,
    ChatRequest,
    ChatResponse,
    EmbeddingProvider,
    ProviderError,
    UsageRecord,
    UsageTracker,
)
from nexus.providers.local import HashingEmbedder, MockChatProvider

log = logging.getLogger(__name__)
T = TypeVar("T", bound=BaseModel)

PROMPT_VERSION = "2026-11-30.1"

# USD per 1M tokens (input, output). Only used when the model is listed; otherwise cost is reported as unknown.
PRICING: dict[str, tuple[float, float]] = {
    "openai:gpt-4.1": (2.0, 8.0),
    "openai:gpt-4.1-mini": (0.4, 1.6),
    "openai:gpt-4o-mini": (0.15, 0.6),
    "anthropic:claude-sonnet-4-5": (3.0, 15.0),
    "anthropic:claude-haiku-4-5": (1.0, 5.0),
    "gemini:gemini-2.5-flash": (0.3, 2.5),
}


def parse_model_ref(ref: str) -> tuple[str, str]:
    if ":" not in ref:
        raise ValueError(f"model reference must be '<provider>:<model>', got {ref!r}")
    provider, model = ref.split(":", 1)
    return provider.strip().lower(), model.strip()


def build_chat_provider(ref: str, settings: Settings) -> ChatProvider:
    provider, model = parse_model_ref(ref)
    t = settings.llm_timeout_seconds
    key = lambda s: s.get_secret_value() if s else None  # noqa: E731
    if provider == "openai":
        return OpenAICompatibleProvider(model, settings.openai_base_url, key(settings.openai_api_key), t)
    if provider == "anthropic":
        return AnthropicProvider(model, settings.anthropic_base_url, key(settings.anthropic_api_key), t)
    if provider == "gemini":
        return GeminiProvider(model, settings.gemini_base_url, key(settings.gemini_api_key), t)
    if provider == "ollama":
        return OllamaProvider(model, settings.ollama_base_url, None, t)
    if provider == "mock":
        if settings.environment == Environment.PRODUCTION:
            raise ValueError("the mock provider is not allowed in production")
        return MockChatProvider(model)
    raise ValueError(f"unknown provider {provider!r}")


def build_embedder(ref: str, settings: Settings) -> EmbeddingProvider:
    provider, model = parse_model_ref(ref)
    if provider == "local":
        m = re.match(r"hashing-(\d+)", model)
        return HashingEmbedder(int(m.group(1)) if m else 384)
    chat = build_chat_provider(ref, settings)
    if not getattr(chat, "capabilities", None) or not chat.capabilities.embeddings:
        raise ValueError(f"provider {provider} does not support embeddings")

    class _Adapter:
        model_id = ref
        dimensions = 0

        async def embed(self, texts: list[str]) -> list[list[float]]:
            return await chat.embed(texts)  # type: ignore[attr-defined]

    return _Adapter()


class RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.interval = 60.0 / max(per_minute, 1)
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._next - now
            self._next = max(now, self._next) + self.interval
        if wait > 0:
            await asyncio.sleep(wait)


class ModelClient:
    """A purpose-bound model (investigation, classification) with retries, fallback and accounting."""

    def __init__(
        self,
        primary: ChatProvider,
        fallbacks: list[ChatProvider],
        settings: Settings,
        purpose: str,
        tracker: UsageTracker | None = None,
    ) -> None:
        self.chain = [primary, *fallbacks]
        self.settings = settings
        self.purpose = purpose
        self.tracker = tracker or UsageTracker()
        self.limiter = RateLimiter(settings.llm_requests_per_minute)

    @property
    def label(self) -> str:
        p = self.chain[0]
        return f"{p.provider}:{p.model}"

    async def complete(self, request: ChatRequest) -> ChatResponse:
        last: Exception | None = None
        for provider in self.chain:
            retries = 0
            while True:
                await self.limiter.acquire()
                t0 = time.perf_counter()
                try:
                    resp = await asyncio.wait_for(
                        provider.complete(request), self.settings.llm_timeout_seconds
                    )
                    self._record(provider, resp, retries, True)
                    return resp
                except (ProviderError, TimeoutError) as exc:
                    last = exc
                    retryable = isinstance(exc, TimeoutError) or exc.retryable
                    self.tracker.add(
                        UsageRecord(
                            provider.provider,
                            provider.model,
                            self.purpose,
                            0,
                            0,
                            (time.perf_counter() - t0) * 1000,
                            None,
                            retries,
                            False,
                            str(exc)[:200],
                        )
                    )
                    if not retryable or retries >= self.settings.llm_max_retries:
                        log.warning("provider %s failed (%s); trying fallback if any", provider.provider, exc)
                        break
                    retries += 1
                    await asyncio.sleep(min(20.0, (2**retries) * 0.5 + random.uniform(0, 0.25)))
        raise ProviderError(f"all providers failed for {self.purpose}: {last}")

    def _record(self, provider: ChatProvider, resp: ChatResponse, retries: int, ok: bool) -> None:
        price = PRICING.get(f"{provider.provider}:{provider.model}")
        cost = None
        if price:
            cost = (resp.usage.prompt_tokens * price[0] + resp.usage.completion_tokens * price[1]) / 1e6
        with tracer.start_as_current_span(f"llm {self.purpose}") as span:
            set_attrs(
                span,
                {
                    "gen_ai.system": provider.provider,
                    "gen_ai.request.model": provider.model,
                    "gen_ai.usage.input_tokens": resp.usage.prompt_tokens,
                    "gen_ai.usage.output_tokens": resp.usage.completion_tokens,
                    "nexus.retries": retries,
                    "nexus.latency_ms": round(resp.latency_ms, 1),
                    "nexus.cost_usd": cost,
                    "nexus.prompt_version": PROMPT_VERSION,
                },
            )
        self.tracker.add(
            UsageRecord(
                provider.provider,
                provider.model,
                self.purpose,
                resp.usage.prompt_tokens,
                resp.usage.completion_tokens,
                resp.latency_ms,
                cost,
                retries,
                ok,
            )
        )

    async def structured(self, messages: list[ChatMessage], schema: type[T], max_attempts: int = 2) -> T:
        """Return a validated instance of ``schema``. Uses native structured output when the provider supports it,
        otherwise prompts for JSON and validates; invalid output is retried once with the validation error."""
        json_schema = schema.model_json_schema()
        native = self.chain[0].capabilities.structured_output or self.chain[0].provider == "anthropic"
        msgs = list(messages)
        if not native:
            msgs.append(
                ChatMessage(
                    role="system",
                    content="Respond ONLY with a JSON object matching this schema:\n"
                    + json.dumps(json_schema),
                )
            )
        err: Exception | None = None
        for _ in range(max_attempts):
            resp = await self.complete(
                ChatRequest(
                    messages=msgs,
                    json_schema=json_schema if native else None,
                    schema_name=schema.__name__,
                    temperature=self.settings.llm_temperature,
                    max_tokens=self.settings.llm_max_tokens,
                )
            )
            try:
                return schema.model_validate_json(_extract_json(resp.text))
            except (ValidationError, ValueError) as exc:
                err = exc
                msgs = [
                    *msgs,
                    ChatMessage(role="assistant", content=resp.text[:4000]),
                    ChatMessage(
                        role="user",
                        content=f"That output was invalid: {str(exc)[:500]}. Return corrected JSON only.",
                    ),
                ]
        raise ProviderError(f"structured output validation failed: {err}")


def _extract_json(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in model output")
    return text[start : end + 1]


class ModelRegistry:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.tracker = UsageTracker()
        self._clients: dict[str, ModelClient | None] = {}
        self.embedder: EmbeddingProvider = build_embedder(settings.embedding_model, settings)

    def client(self, purpose: str) -> ModelClient | None:
        """Return a model client for 'investigation' or 'classification', or None in deterministic mode."""
        if purpose in self._clients:
            return self._clients[purpose]
        ref = (
            self.settings.investigation_model
            if purpose == "investigation"
            else (self.settings.classification_model or self.settings.investigation_model)
        )
        if not ref:
            self._clients[purpose] = None
            return None
        fallbacks = [build_chat_provider(r, self.settings) for r in self.settings.fallback_models]
        client = ModelClient(
            build_chat_provider(ref, self.settings), fallbacks, self.settings, purpose, self.tracker
        )
        self._clients[purpose] = client
        return client

    def override(self, purpose: str, client: ModelClient | None) -> None:
        self._clients[purpose] = client
