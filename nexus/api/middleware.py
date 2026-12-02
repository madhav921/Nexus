"""HTTP middleware: correlation IDs, security headers, request size limits and rate limiting (pure ASGI)."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from nexus.observability.logging import correlation_id

log = logging.getLogger(__name__)

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), camera=(), microphone=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (
        b"content-security-policy",
        b"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
    ),
    (b"cache-control", b"no-store"),
]
_DOCS_CSP = b"default-src 'self' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"


async def _json(
    send: Send, status: int, body: dict[str, Any], extra: list[tuple[bytes, bytes]] | None = None
) -> None:
    data = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(data)).encode()),
                *(extra or []),
            ],
        }
    )
    await send({"type": "http.response.body", "body": data})


class CorrelationAndHeaders:
    def __init__(self, app: ASGIApp, hsts: bool = False) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        raw = headers.get(b"x-request-id", b"").decode()[:64]
        cid = raw if raw and all(c.isalnum() or c in "-_" for c in raw) else uuid.uuid4().hex
        token = correlation_id.set(cid)
        docs = scope["path"].startswith(("/docs", "/redoc"))

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                existing = {k.lower() for k, _ in hdrs}
                for k, v in SECURITY_HEADERS:
                    if k == b"content-security-policy" and docs:
                        v = _DOCS_CSP
                    if k not in existing:
                        hdrs.append((k, v))
                if self.hsts:
                    hdrs.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                hdrs.append((b"x-request-id", cid.encode()))
                message["headers"] = hdrs
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            correlation_id.reset(token)


class BodySizeLimit:
    """Rejects bodies above a limit using Content-Length and by counting streamed bytes."""

    def __init__(
        self, app: ASGIApp, max_bytes: int, upload_max_bytes: int, upload_prefixes: tuple[str, ...]
    ) -> None:
        self.app = app
        self.max = max_bytes
        self.upload_max = upload_max_bytes
        self.upload_prefixes = upload_prefixes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.upload_max if scope["path"].startswith(self.upload_prefixes) else self.max
        length = dict(scope.get("headers") or []).get(b"content-length")
        if length is not None and length.isdigit() and int(length) > limit:
            await _json(
                send, 413, {"error": {"code": "payload_too_large", "message": f"body exceeds {limit} bytes"}}
            )
            return
        received = 0

        async def limited() -> Message:
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    raise _TooLarge()
            return msg

        try:
            await self.app(scope, limited, send)
        except _TooLarge:
            await _json(
                send, 413, {"error": {"code": "payload_too_large", "message": f"body exceeds {limit} bytes"}}
            )


class _TooLarge(Exception):
    pass


class RateLimiter:
    """Sliding-window limiter keyed by client IP and route bucket. Uses Redis when available (multi-instance)."""

    def __init__(
        self,
        app: ASGIApp,
        per_minute: int,
        auth_per_minute: int,
        redis: Any = None,
        client_ip_header: str | None = None,
    ) -> None:
        self.app = app
        self.limits = {"api": per_minute, "auth": auth_per_minute}
        self.redis = redis
        self.client_ip_header = client_ip_header.lower().encode() if client_ip_header else None
        self.windows: dict[str, deque[float]] = defaultdict(deque)

    def _client(self, scope: Scope) -> str:
        if self.client_ip_header:
            fwd = dict(scope.get("headers") or []).get(self.client_ip_header)
            if fwd:
                return fwd.decode(errors="replace").split(",")[0].strip()[:64]
        client = scope.get("client")
        return client[0] if client else "unknown"

    async def _hit(self, key: str, limit: int) -> bool:
        if self.redis is not None:
            try:
                bucket = f"nexus:rl:{key}:{int(time.time() // 60)}"
                n = await self.redis.incr(bucket)
                if n == 1:
                    await self.redis.expire(bucket, 70)
                return int(n) <= limit
            except Exception as exc:  # fall back to the in-process window when Redis is unavailable
                log.warning("rate limiter falling back to in-process window: %s", type(exc).__name__)
        now = time.monotonic()
        q = self.windows[key]
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if scope["type"] != "http" or not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return
        if self.redis is None and "app" in scope:
            svc = getattr(scope["app"].state, "services", None)
            self.redis = svc.container.redis if svc is not None else None
        # strict limit only on credential-guessing surfaces; token refresh/logout use the general bucket
        bucket = "auth" if path in ("/api/v1/auth/login", "/api/v1/auth/register") else "api"
        if not await self._hit(f"{bucket}:{self._client(scope)}", self.limits[bucket]):
            await _json(
                send,
                429,
                {"error": {"code": "rate_limited", "message": "too many requests"}},
                [(b"retry-after", b"60")],
            )
            return
        await self.app(scope, receive, send)
