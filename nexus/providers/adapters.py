"""HTTP adapters for OpenAI-compatible, Anthropic, Gemini and Ollama APIs (httpx, no vendor SDKs).

Each adapter declares its capabilities; callers must check them instead of assuming uniform features.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from nexus.providers.interfaces import (
    Capabilities,
    ChatRequest,
    ChatResponse,
    ProviderError,
    ToolCall,
    Usage,
)


def _raise_for(resp: httpx.Response, provider: str) -> None:
    if resp.status_code < 400:
        return
    retryable = resp.status_code in (408, 409, 425, 429) or resp.status_code >= 500
    body = resp.text[:300]
    raise ProviderError(
        f"{provider} HTTP {resp.status_code}: {body}", retryable=retryable, status=resp.status_code
    )


class _HttpAdapter:
    provider = "base"

    def __init__(
        self,
        model: str,
        base_url: str,
        api_key: str | None,
        timeout: float,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.client = client or httpx.AsyncClient(base_url=base_url.rstrip("/"), timeout=timeout)

    async def _post(
        self, path: str, payload: dict[str, Any], headers: dict[str, str]
    ) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        try:
            resp = await self.client.post(path, json=payload, headers=headers)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise ProviderError(f"{self.provider} transport error: {exc}", retryable=True) from exc
        _raise_for(resp, self.provider)
        return resp.json(), (time.perf_counter() - t0) * 1000


class OpenAICompatibleProvider(_HttpAdapter):
    """OpenAI Chat Completions and any compatible server (vLLM, LM Studio, OpenRouter, Azure-compatible gateways)."""

    provider = "openai"
    capabilities = Capabilities(
        structured_output=True, tool_calling=True, streaming=True, embeddings=True, max_context_tokens=128000
    )

    async def complete(self, request: ChatRequest) -> ChatResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "messages": [m.model_dump(exclude_none=True) for m in request.messages],
        }
        if request.json_schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": request.schema_name, "schema": request.json_schema, "strict": False},
            }
        if request.tools:
            payload["tools"] = [{"type": "function", "function": t.model_dump()} for t in request.tools]
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        data, ms = await self._post("/chat/completions", payload, headers)
        choice = data["choices"][0]
        msg = choice.get("message", {})
        calls = [
            ToolCall(
                id=c["id"],
                name=c["function"]["name"],
                arguments=json.loads(c["function"].get("arguments") or "{}"),
            )
            for c in msg.get("tool_calls") or []
        ]
        u = data.get("usage", {})
        return ChatResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            model=data.get("model", self.model),
            provider=self.provider,
            latency_ms=ms,
            finish_reason=choice.get("finish_reason"),
            usage=Usage(
                prompt_tokens=u.get("prompt_tokens", 0), completion_tokens=u.get("completion_tokens", 0)
            ),
        )

    async def embed(self, texts: list[str]) -> list[list[float]]:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        data, _ = await self._post("/embeddings", {"model": self.model, "input": texts}, headers)
        return [d["embedding"] for d in sorted(data["data"], key=lambda d: d["index"])]


class AnthropicProvider(_HttpAdapter):
    provider = "anthropic"
    capabilities = Capabilities(
        structured_output=False,
        tool_calling=True,
        streaming=True,
        embeddings=False,
        max_context_tokens=200000,
    )

    async def complete(self, request: ChatRequest) -> ChatResponse:
        system = "\n\n".join(m.content for m in request.messages if m.role == "system")
        messages = [
            {"role": "assistant" if m.role == "assistant" else "user", "content": m.content}
            for m in request.messages
            if m.role != "system"
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "messages": messages,
        }
        if system:
            payload["system"] = system
        tools = list(request.tools)
        if request.json_schema:
            # Structured output via a forced tool call: the tool's input schema is the response schema.
            from nexus.providers.interfaces import ToolDefinition

            tools.append(
                ToolDefinition(
                    name=request.schema_name,
                    description="Return the structured response.",
                    parameters=request.json_schema,
                )
            )
            payload["tool_choice"] = {"type": "tool", "name": request.schema_name}
        if tools:
            payload["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools
            ]
        headers = {"x-api-key": self.api_key or "", "anthropic-version": "2023-06-01"}
        data, ms = await self._post("/v1/messages", payload, headers)
        text_parts, calls = [], []
        for block in data.get("content", []):
            if block.get("type") == "text":
                text_parts.append(block["text"])
            elif block.get("type") == "tool_use":
                if request.json_schema and block["name"] == request.schema_name:
                    text_parts.append(json.dumps(block.get("input", {})))
                else:
                    calls.append(
                        ToolCall(id=block["id"], name=block["name"], arguments=block.get("input", {}))
                    )
        u = data.get("usage", {})
        return ChatResponse(
            text="".join(text_parts),
            tool_calls=calls,
            model=data.get("model", self.model),
            provider=self.provider,
            latency_ms=ms,
            finish_reason=data.get("stop_reason"),
            usage=Usage(prompt_tokens=u.get("input_tokens", 0), completion_tokens=u.get("output_tokens", 0)),
        )


class GeminiProvider(_HttpAdapter):
    provider = "gemini"
    capabilities = Capabilities(
        structured_output=True, tool_calling=True, streaming=True, embeddings=True, max_context_tokens=1000000
    )

    async def complete(self, request: ChatRequest) -> ChatResponse:
        system = "\n\n".join(m.content for m in request.messages if m.role == "system")
        contents = [
            {"role": "model" if m.role == "assistant" else "user", "parts": [{"text": m.content}]}
            for m in request.messages
            if m.role != "system"
        ]
        gen: dict[str, Any] = {"temperature": request.temperature, "maxOutputTokens": request.max_tokens}
        if request.json_schema:
            gen["responseMimeType"] = "application/json"
            gen["responseJsonSchema"] = request.json_schema
        payload: dict[str, Any] = {"contents": contents, "generationConfig": gen}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if request.tools:
            payload["tools"] = [{"functionDeclarations": [t.model_dump() for t in request.tools]}]
        headers = {"x-goog-api-key": self.api_key or ""}
        data, ms = await self._post(f"/v1beta/models/{self.model}:generateContent", payload, headers)
        cand = (data.get("candidates") or [{}])[0]
        text, calls = "", []
        for i, part in enumerate(cand.get("content", {}).get("parts", [])):
            if "text" in part:
                text += part["text"]
            if "functionCall" in part:
                fc = part["functionCall"]
                calls.append(ToolCall(id=f"call_{i}", name=fc["name"], arguments=fc.get("args", {})))
        u = data.get("usageMetadata", {})
        return ChatResponse(
            text=text,
            tool_calls=calls,
            model=self.model,
            provider=self.provider,
            latency_ms=ms,
            finish_reason=cand.get("finishReason"),
            usage=Usage(
                prompt_tokens=u.get("promptTokenCount", 0), completion_tokens=u.get("candidatesTokenCount", 0)
            ),
        )

    async def embed(self, texts: list[str]) -> list[list[float]]:
        headers = {"x-goog-api-key": self.api_key or ""}
        payload = {
            "requests": [
                {"model": f"models/{self.model}", "content": {"parts": [{"text": t}]}} for t in texts
            ]
        }
        data, _ = await self._post(f"/v1beta/models/{self.model}:batchEmbedContents", payload, headers)
        return [e["values"] for e in data["embeddings"]]


class OllamaProvider(_HttpAdapter):
    provider = "ollama"
    capabilities = Capabilities(
        structured_output=True, tool_calling=True, streaming=True, embeddings=True, max_context_tokens=8192
    )

    async def complete(self, request: ChatRequest) -> ChatResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "options": {"temperature": request.temperature, "num_predict": request.max_tokens},
        }
        if request.json_schema:
            payload["format"] = request.json_schema
        if request.tools:
            payload["tools"] = [{"type": "function", "function": t.model_dump()} for t in request.tools]
        data, ms = await self._post("/api/chat", payload, {})
        msg = data.get("message", {})
        calls = [
            ToolCall(id=f"call_{i}", name=c["function"]["name"], arguments=c["function"].get("arguments", {}))
            for i, c in enumerate(msg.get("tool_calls") or [])
        ]
        return ChatResponse(
            text=msg.get("content", ""),
            tool_calls=calls,
            model=self.model,
            provider=self.provider,
            latency_ms=ms,
            finish_reason=data.get("done_reason"),
            usage=Usage(
                prompt_tokens=data.get("prompt_eval_count", 0), completion_tokens=data.get("eval_count", 0)
            ),
        )

    async def embed(self, texts: list[str]) -> list[list[float]]:
        data, _ = await self._post("/api/embed", {"model": self.model, "input": texts}, {})
        return list(data["embeddings"])
