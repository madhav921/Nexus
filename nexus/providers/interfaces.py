"""Provider-neutral LLM interfaces. Provider-specific code lives only in the adapter modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_call_id: str | None = None
    name: str | None = None


class ToolDefinition(BaseModel):
    name: str
    description: str
    parameters: dict[str, Any]


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: dict[str, Any]


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ChatRequest(BaseModel):
    messages: list[ChatMessage]
    json_schema: dict[str, Any] | None = None
    schema_name: str = "response"
    tools: list[ToolDefinition] = Field(default_factory=list)
    temperature: float = 0.1
    max_tokens: int = 2000


class ChatResponse(BaseModel):
    text: str
    tool_calls: list[ToolCall] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    model: str
    provider: str
    latency_ms: float = 0.0
    finish_reason: str | None = None


@dataclass(frozen=True)
class Capabilities:
    structured_output: bool = False
    tool_calling: bool = False
    streaming: bool = False
    embeddings: bool = False
    max_context_tokens: int = 8192


class ProviderError(Exception):
    def __init__(self, message: str, retryable: bool = False, status: int | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class ChatProvider(Protocol):
    provider: str
    model: str
    capabilities: Capabilities

    async def complete(self, request: ChatRequest) -> ChatResponse: ...


class EmbeddingProvider(Protocol):
    model_id: str
    dimensions: int

    async def embed(self, texts: list[str]) -> list[list[float]]: ...


@dataclass
class UsageRecord:
    provider: str
    model: str
    purpose: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    cost_usd: float | None
    retries: int
    success: bool
    error: str | None = None


@dataclass
class UsageTracker:
    records: list[UsageRecord] = field(default_factory=list)

    def add(self, rec: UsageRecord) -> None:
        self.records.append(rec)

    @property
    def total_tokens(self) -> int:
        return sum(r.prompt_tokens + r.completion_tokens for r in self.records)

    @property
    def total_cost(self) -> float:
        return round(sum(r.cost_usd or 0.0 for r in self.records), 6)
