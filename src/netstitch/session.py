"""Origin-scoped named auth profiles / 'master request' support (FR-9, NFR-6, I-4)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from netstitch.graph.repo import AssetGraph
from netstitch.graph.schema import canonical_json, utc_now

_DEFAULT_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-auth-token",
        "x-api-key",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_LOGIN_REDIRECT_RE = re.compile(
    r"(?i)(/login|/signin|/sign-in|/auth|/sso|/oauth|/saml|login=|return_?to=)"
)
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class SessionScopeError(ValueError):
    """Raised when an auth profile definition is invalid or unscoped."""


def _normalize_origin_prefix(entry: str) -> str:
    raw = entry.strip()
    if not raw:
        raise SessionScopeError("Empty session scope entry")
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise SessionScopeError(f"Invalid origin in session scope: {entry!r}")
        host = parts.hostname.lower().rstrip(".")
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        default_port = 443 if parts.scheme.lower() == "https" else 80
        port = parts.port
        if port is not None and port != default_port:
            return f"{parts.scheme.lower()}://{host}:{port}/"
        return f"{parts.scheme.lower()}://{host}/"
    return raw.lower().rstrip(".")


def _target_matches_scope_entry(target_url: str, rule: str) -> bool:
    parts = urlsplit(target_url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname.lower().rstrip(".")
    host_for_url = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    port = parts.port
    target_origin = (
        f"{scheme}://{host_for_url}:{port}/"
        if port is not None and port != default_port
        else f"{scheme}://{host_for_url}/"
    )

    if "://" in rule:
        return target_origin == rule
    if rule.startswith("*."):
        suffix = rule[2:]
        return host.endswith("." + suffix) and len(host) > len(suffix) + 1
    try:
        ip = ipaddress.ip_address(host)
        if "/" in rule:
            net = ipaddress.ip_network(rule, strict=False)
            return net.version == ip.version and ip in net
        return ip == ipaddress.ip_address(rule)
    except ValueError:
        pass
    return host == rule


def extract_auth_headers_from_raw_request(
    raw_request: str,
    *,
    extra_header_names: Sequence[str] = (),
) -> dict[str, str]:
    """Parse a captured 'master request' and extract auth headers only."""
    allowed = {h.strip().lower() for h in extra_header_names if h.strip()} | _DEFAULT_AUTH_HEADERS
    extracted: dict[str, str] = {}
    lines = raw_request.splitlines()
    # Skip request line if present (e.g. "GET /api HTTP/1.1").
    start_idx = 1 if lines and re.match(r"^[A-Z]+\s+\S+\s+HTTP/", lines[0].strip()) else 0
    for line in lines[start_idx:]:
        if not line.strip():
            break  # End of headers
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        clean_name = name.strip()
        if clean_name.lower() in allowed:
            extracted[clean_name] = val.strip()
    return extracted


@dataclass(frozen=True, slots=True)
class AuthProfile:
    """In-memory named auth profile bound to an explicit origin/SSO scope."""

    name: str
    origin_scope: tuple[str, ...]
    headers: dict[str, str] = field(repr=False)
    created_at: str = field(default_factory=utc_now)
    expires_at: str | None = None

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise SessionScopeError("AuthProfile name must not be empty")
        if not self.origin_scope:
            raise SessionScopeError(
                "AuthProfile requires an explicit non-empty origin_scope (FR-9 safety rule)"
            )
        if not self.headers:
            raise SessionScopeError("AuthProfile must contain at least one auth header")

    def __repr__(self) -> str:
        # Invariant I-4: never leak auth header values via repr/tracebacks.
        redacted = {k: "[REDACTED]" for k in self.headers}
        return (
            f"AuthProfile(name={self.name!r}, origin_scope={self.origin_scope!r}, "
            f"headers={redacted!r}, expires_at={self.expires_at!r})"
        )

    def is_expired(self, *, now: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        ref = now if now is not None else datetime.now(timezone.utc)
        ref_str = ref.isoformat(timespec="microseconds").replace("+00:00", "Z")
        return self.expires_at <= ref_str

    def matches_url(self, url: str) -> bool:
        return any(_target_matches_scope_entry(url, rule) for rule in self.origin_scope)


def should_replay_auth(status_code: int, *, location_header: str | None = None) -> bool:
    """Return True if response indicates unauthenticated access (401 or login redirect)."""
    if status_code == 401:
        return True
    if status_code in _REDIRECT_CODES and location_header:
        return bool(_LOGIN_REDIRECT_RE.search(location_header))
    return False


class SessionRegistry:
    """Manages FR-9 auth profiles in memory; persists metadata only in SQLite (I-4)."""

    def __init__(self, graph: AssetGraph | None = None) -> None:
        self._graph = graph
        self._profiles: dict[str, AuthProfile] = {}

    def register(
        self,
        name: str,
        origin_scope: Sequence[str],
        headers: dict[str, str],
        *,
        expires_at: str | None = None,
    ) -> AuthProfile:
        normalized_scope = tuple(_normalize_origin_prefix(s) for s in origin_scope if s.strip())
        profile = AuthProfile(
            name=name.strip(),
            origin_scope=normalized_scope,
            headers=dict(headers),
            expires_at=expires_at,
        )
        self._profiles[profile.name] = profile

        if self._graph is not None:
            # Persist metadata only — NEVER secret header values!
            with self._graph.transaction():
                self._graph.conn.execute(
                    """
                    INSERT INTO session (name, scope_json, header_names_json, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        scope_json        = excluded.scope_json,
                        header_names_json = excluded.header_names_json,
                        expires_at        = excluded.expires_at
                    """,
                    (
                        profile.name,
                        canonical_json(list(profile.origin_scope)),
                        canonical_json(sorted(profile.headers.keys())),
                        profile.created_at,
                        profile.expires_at,
                    ),
                )
        return profile

    def register_from_master_request(
        self,
        name: str,
        origin_scope: Sequence[str],
        raw_request: str,
        *,
        extra_header_names: Sequence[str] = (),
        expires_at: str | None = None,
    ) -> AuthProfile:
        headers = extract_auth_headers_from_raw_request(
            raw_request, extra_header_names=extra_header_names
        )
        return self.register(name, origin_scope, headers, expires_at=expires_at)

    def select_for_response(
        self,
        target_url: str,
        status_code: int,
        *,
        location_header: str | None = None,
        now: datetime | None = None,
    ) -> AuthProfile | None:
        """Select a matching non-expired profile iff response demands authentication."""
        if not should_replay_auth(status_code, location_header=location_header):
            return None
        for profile in self._profiles.values():
            if profile.is_expired(now=now):
                continue
            if profile.matches_url(target_url):
                return profile
        return None
