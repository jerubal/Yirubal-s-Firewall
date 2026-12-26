"""Redacted, append-only UTC JSONL operator log (FR-19, NFR-6, Invariant I-4)."""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netstitch.graph.schema import utc_now

_REDACTED = "[REDACTED]"

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "token",
        "bearer",
        "bearer_token",
        "bridge_token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "jwt",
        "session_token",
        "x-auth-token",
    }
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+\-/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Authorization\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Proxy-Authorization\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Set-Cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    # Three-segment compact JWTs (eyJ...)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), _REDACTED),
)


def redact_string(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact known secret patterns and explicit literals from text."""
    out = text
    for secret in extra_secrets:
        if secret:
            out = out.replace(secret, _REDACTED)
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_value(value: Any, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively redact sensitive dict keys and string secrets."""
    if isinstance(value, str):
        return redact_string(value, extra_secrets=extra_secrets)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _SENSITIVE_KEYS:
                sanitized[key_str] = _REDACTED
            else:
                sanitized[key_str] = redact_value(v, extra_secrets=extra_secrets)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [redact_value(item, extra_secrets=extra_secrets) for item in value]
    return value


class OperatorLog:
    """Thread-safe, append-only JSONL operator log with mode 0600 (FR-19)."""

    def __init__(
        self,
        path: str | Path,
        *,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        if not self.path.exists():
            self.path.write_text("", encoding="utf-8")
        os.chmod(self.path, 0o600)

    def add_secret(self, secret: str) -> None:
        if secret:
            with self._lock:
                self._extra_secrets = (*self._extra_secrets, secret)

    def append(
        self,
        event: str,
        *,
        timestamp: str | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Append a redacted UTC-timestamped JSONL record."""
        with self._lock:
            secrets_snapshot = self._extra_secrets
            record: dict[str, Any] = {
                "ts": timestamp or utc_now(),
                "event": redact_string(event, extra_secrets=secrets_snapshot),
            }
            for key, val in fields.items():
                if key.lower() in _SENSITIVE_KEYS:
                    record[key] = _REDACTED
                else:
                    record[key] = redact_value(val, extra_secrets=secrets_snapshot)

            line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            os.chmod(self.path, 0o600)
            return record

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for raw_line in self.path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line:
                entries.append(json.loads(line))
        return entries
