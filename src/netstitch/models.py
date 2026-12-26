"""Shared typed data models for NetStitch."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ParsedSan:
    """Subject Alternative Name (or CN fallback) extracted from ssl-cert."""

    value: str
    kind: str  # "dns" | "ip" | "cn"
    is_wildcard: bool = False


@dataclass(frozen=True, slots=True)
class ParsedPort:
    """Normalized port observation extracted from Nmap XML."""

    proto: str
    portid: int
    state: str
    reason: str | None = None
    service_name: str | None = None
    tunnel: str | None = None
    product: str | None = None
    version: str | None = None
    cpe: str | None = None
    ostype: str | None = None
    sans: tuple[ParsedSan, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedHost:
    """Normalized host observation extracted from Nmap XML."""

    addr: str
    status: str = "up"
    mac: str | None = None
    vendor: str | None = None
    ostype: str | None = None
    hostnames: tuple[str, ...] = ()
    ports: tuple[ParsedPort, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedScan:
    """Top-level result of parsing an Nmap XML document."""

    scanner: str
    args: str
    xml_version: str
    nmap_version: str | None = None
    hosts: tuple[ParsedHost, ...] = ()
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Audit-ready result of evaluating a target against ScopeAllowlist."""

    target: str
    resolved_ip: str | None
    allowed: bool
    rule_matched: str
    reason: str
