"""Redaction of secrets/PII before telemetry leaves Nexus (LLM providers, MCP clients, exported reports)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    ("bearer", re.compile(r"(?i)\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{12,}"), r"\1 [REDACTED_TOKEN]"),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        "api_key",
        re.compile(
            r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)"
            r"(\s*[=:]\s*|\"\s*:\s*\")([^\s\"',;&]{3,})"
        ),
        r"\1\2[REDACTED]",
    ),
    ("conn_string", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^:/\s]+):([^@/\s]+)@"), r"\1:[REDACTED]@"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_NUMBER]"),
]
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class Redactor:
    def __init__(self, redact_ips: bool = False, enabled: bool = True) -> None:
        self.redact_ips = redact_ips
        self.enabled = enabled

    def text(self, value: str) -> str:
        if not self.enabled or not value:
            return value
        out = value
        for name, pattern, repl in _RULES:
            out = pattern.sub(_card_sub, out) if name == "card" else pattern.sub(repl, out)
        if self.redact_ips:
            out = _IPV4.sub("[REDACTED_IP]", out)
        return out

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, Mapping):
            return {k: ("[REDACTED]" if _sensitive_key(str(k)) else self.obj(v)) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [self.obj(v) for v in value]
        return value


def _card_sub(m: re.Match[str]) -> str:
    return "[REDACTED_NUMBER]" if _luhn(m.group(0)) else m.group(0)


def _sensitive_key(key: str) -> bool:
    k = key.lower()
    return any(
        s in k for s in ("password", "secret", "token", "api_key", "apikey", "authorization", "cookie")
    )


def _luhn(raw: str) -> bool:
    digits = [int(c) for c in raw if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0
