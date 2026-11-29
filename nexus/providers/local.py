"""Local, credential-free providers.

* ``HashingEmbedder`` — deterministic feature-hashing embeddings (word unigrams + bigrams + char trigrams,
  signed hashing, L2-normalised). A genuine lexical embedding suitable for offline retrieval; lower semantic
  quality than neural embedders, which you can enable via NEXUS_EMBEDDING_MODEL.
* ``MockChatProvider`` — scripted responses for *tests only*; refused in production by the registry.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import re
from collections.abc import Callable

from nexus.providers.interfaces import Capabilities, ChatRequest, ChatResponse, Usage

_TOKEN = re.compile(r"[a-z0-9_]+")


class HashingEmbedder:
    def __init__(self, dimensions: int = 384) -> None:
        self.dimensions = dimensions
        self.model_id = f"local:hashing-{dimensions}"

    def _features(self, text: str) -> list[str]:
        words = _TOKEN.findall(text.lower())
        feats = [f"w:{w}" for w in words]
        feats += [f"b:{a}_{b}" for a, b in itertools.pairwise(words)]
        for w in words:
            padded = f"#{w}#"
            feats += [f"c:{padded[i : i + 3]}" for i in range(len(padded) - 2)]
        return feats

    def embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dimensions
        for f in self._features(text):
            h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "big")
            weight = 1.0 if f.startswith("w:") else (0.7 if f.startswith("b:") else 0.25)
            vec[h % self.dimensions] += weight if (h >> 63) & 1 else -weight
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_one(t) for t in texts]


class MockChatProvider:
    """Deterministic scripted provider. Each call pops the next scripted response or uses a responder."""

    provider = "mock"
    capabilities = Capabilities(structured_output=True, tool_calling=False, max_context_tokens=32000)

    def __init__(
        self,
        model: str = "mock",
        script: list[str] | None = None,
        responder: Callable[[ChatRequest], str] | None = None,
    ) -> None:
        self.model = model
        self.script = list(script or [])
        self.responder = responder
        self.requests: list[ChatRequest] = []

    async def complete(self, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if self.responder is not None:
            text = self.responder(request)
        elif self.script:
            text = self.script.pop(0)
        else:
            text = json.dumps({})
        prompt = sum(len(m.content) for m in request.messages) // 4
        return ChatResponse(
            text=text,
            model=self.model,
            provider=self.provider,
            usage=Usage(prompt_tokens=prompt, completion_tokens=len(text) // 4),
        )
