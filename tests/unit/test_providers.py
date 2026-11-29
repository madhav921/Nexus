from __future__ import annotations

import json

import httpx
import pytest
from pydantic import BaseModel

from nexus.config import Settings
from nexus.providers.adapters import (
    AnthropicProvider,
    GeminiProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
)
from nexus.providers.interfaces import ChatMessage, ChatRequest, ProviderError
from nexus.providers.local import HashingEmbedder, MockChatProvider
from nexus.providers.registry import ModelClient, ModelRegistry, build_chat_provider, parse_model_ref


class Out(BaseModel):
    answer: str


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://x")


REQ = ChatRequest(
    messages=[ChatMessage(role="system", content="sys"), ChatMessage(role="user", content="hi")],
    json_schema=Out.model_json_schema(),
    schema_name="Out",
)


async def test_openai_adapter_request_and_parse():
    seen = {}

    def h(req: httpx.Request) -> httpx.Response:
        seen.update(json.loads(req.content))
        assert req.headers["authorization"] == "Bearer k"
        return httpx.Response(
            200,
            json={
                "model": "m",
                "choices": [{"message": {"content": '{"answer":"a"}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2},
            },
        )

    r = await OpenAICompatibleProvider("m", "https://x", "k", 5, _client(h)).complete(REQ)
    assert r.text == '{"answer":"a"}' and r.usage.total == 7
    assert seen["response_format"]["type"] == "json_schema"


async def test_anthropic_structured_via_forced_tool():
    def h(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        assert body["system"] == "sys" and body["tool_choice"] == {"type": "tool", "name": "Out"}
        assert req.headers["x-api-key"] == "k"
        return httpx.Response(
            200,
            json={
                "model": "c",
                "content": [{"type": "tool_use", "id": "t", "name": "Out", "input": {"answer": "b"}}],
                "usage": {"input_tokens": 3, "output_tokens": 1},
                "stop_reason": "tool_use",
            },
        )

    r = await AnthropicProvider("c", "https://x", "k", 5, _client(h)).complete(REQ)
    assert json.loads(r.text) == {"answer": "b"}


async def test_gemini_and_ollama_adapters():
    def g(req: httpx.Request) -> httpx.Response:
        assert "generateContent" in str(req.url)
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": '{"answer":"c"}'}]}}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
            },
        )

    assert (await GeminiProvider("g", "https://x", "k", 5, _client(g)).complete(REQ)).text == '{"answer":"c"}'

    def o(req: httpx.Request) -> httpx.Response:
        assert json.loads(req.content)["format"]["type"] == "object"
        return httpx.Response(
            200, json={"message": {"content": '{"answer":"d"}'}, "prompt_eval_count": 1, "eval_count": 1}
        )

    assert (
        await OllamaProvider("l", "https://x", None, 5, _client(o)).complete(REQ)
    ).text == '{"answer":"d"}'


async def test_retry_then_fallback_and_usage_tracking():
    calls = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, text="overloaded")

    settings = Settings(_env_file=None, llm_max_retries=1, llm_requests_per_minute=100000)
    primary = OpenAICompatibleProvider("m", "https://x", "k", 5, _client(flaky))
    fallback = MockChatProvider(script=['{"answer":"from fallback"}'])
    client = ModelClient(primary, [fallback], settings, "test")
    import nexus.providers.registry as reg

    async def no_sleep(_s: float) -> None:
        return None

    reg.asyncio.sleep, orig = no_sleep, reg.asyncio.sleep  # type: ignore[assignment]
    try:
        out = await client.structured([ChatMessage(role="user", content="q")], Out)
    finally:
        reg.asyncio.sleep = orig  # type: ignore[assignment]
    assert out.answer == "from fallback" and calls["n"] == 2
    assert any(not r.success for r in client.tracker.records) and client.tracker.records[-1].success


async def test_structured_output_repairs_invalid_json_once():
    mock = MockChatProvider(script=["not json", '{"answer": "fixed"}'])
    client = ModelClient(mock, [], Settings(_env_file=None, llm_requests_per_minute=100000), "t")
    assert (await client.structured([ChatMessage(role="user", content="q")], Out)).answer == "fixed"
    assert len(mock.requests) == 2 and "invalid" in mock.requests[1].messages[-1].content


async def test_non_retryable_error_raises():
    client = ModelClient(
        OpenAICompatibleProvider("m", "https://x", "k", 5, _client(lambda r: httpx.Response(401))),
        [],
        Settings(_env_file=None),
        "t",
    )
    with pytest.raises(ProviderError):
        await client.complete(REQ)


def test_registry_configuration_and_production_guard():
    assert parse_model_ref("anthropic:claude-x") == ("anthropic", "claude-x")
    with pytest.raises(ValueError):
        parse_model_ref("nocolon")
    assert ModelRegistry(Settings(_env_file=None)).client("investigation") is None  # deterministic mode
    s = Settings(_env_file=None, investigation_model="ollama:llama3.1")
    assert ModelRegistry(s).client("investigation").label == "ollama:llama3.1"
    prod = Settings(
        _env_file=None,
        environment="production",
        jwt_secret="x" * 40,
        database_url="postgresql+asyncpg://u:p@h/db",
    )
    with pytest.raises(ValueError):
        build_chat_provider("mock:m", prod)


async def test_hashing_embedder_is_deterministic_and_semantic_ish():
    e = HashingEmbedder(256)
    a, b, c = await e.embed(
        ["database connection pool exhausted", "db connection pool exhaustion", "tls certificate"]
    )
    from nexus.knowledge.retrieval import cosine

    assert a == (await e.embed(["database connection pool exhausted"]))[0]
    assert cosine(a, b) > cosine(a, c)
