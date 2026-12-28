"""Fail-closed IPv4/IPv6 CIDR and domain allowlist/denylist engine (C1 / FR-17)."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from netstitch.models import ScopeDecision

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "ws", "wss"})


class ScopeError(ValueError):
    """Raised when scope configuration or target syntax is invalid."""


def normalize_ip(raw: str) -> IPAddress:
    """Parse an IP literal and unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)."""
    cleaned = raw.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _normalize_network(raw: str) -> IPNetwork:
    net = ipaddress.ip_network(raw.strip(), strict=False)
    if (
        isinstance(net, ipaddress.IPv6Network)
        and net.prefixlen >= 96
        and net.network_address.ipv4_mapped is not None
        and net.broadcast_address.ipv4_mapped is not None
    ):
        return ipaddress.IPv4Network(
            (str(net.network_address.ipv4_mapped), net.prefixlen - 96), strict=False
        )
    return net


def _validate_domain_labels(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    labels = domain.split(".")
    return all(_LABEL_RE.match(label) for label in labels)


def _normalize_host_token(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ScopeError("Empty target")
    if cleaned.startswith("-"):
        raise ScopeError(f"Target must not start with '-': {raw!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ScopeError(f"Control or whitespace character in target: {raw!r}")
    if any(ch in cleaned for ch in ("/", "\\", "?", "#", "@")):
        raise ScopeError(f"Unexpected URI separator in target: {raw!r}")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.lower().rstrip(".")


def validate_nmap_target(raw: str) -> str:
    """Validate a target token before placing it after `--` in Nmap argv."""
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ScopeError(f"Invalid Nmap target: {raw!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ScopeError(f"Invalid character in Nmap target: {raw!r}")
    if "/" in cleaned:
        try:
            return str(_normalize_network(cleaned))
        except ValueError as exc:
            raise ScopeError(f"Invalid CIDR target: {raw!r}") from exc
    token = _normalize_host_token(cleaned)
    try:
        return str(normalize_ip(token))
    except ValueError:
        pass
    if not _validate_domain_labels(token):
        raise ScopeError(f"Invalid hostname target: {raw!r}")
    return token


def validate_port_list(ports: Sequence[int]) -> tuple[int, ...]:
    """Validate a sequence of TCP/UDP port numbers (1..65535)."""
    validated: list[int] = []
    seen: set[int] = set()
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int):
            raise ScopeError(f"Port must be an integer: {p!r}")
        if p < 1 or p > 65535:
            raise ScopeError(f"Port out of range (1..65535): {p}")
        if p not in seen:
            seen.add(p)
            validated.append(p)
    if not validated:
        raise ScopeError("Port list must not be empty")
    return tuple(validated)


def _default_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    results: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str) and addr not in results:
            results.append(addr)
    return results


@dataclass(frozen=True, slots=True)
class _RuleSet:
    networks: tuple[IPNetwork, ...]
    exact_domains: tuple[str, ...]
    wildcard_suffixes: tuple[str, ...]  # suffix without leading "*.", e.g. "example.com"

    @property
    def is_empty(self) -> bool:
        return not (self.networks or self.exact_domains or self.wildcard_suffixes)

    def match_ip(self, ip: IPAddress) -> str | None:
        for net in self.networks:
            if net.version == ip.version and ip in net:
                return str(net)
        return None

    def match_domain(self, domain: str) -> str | None:
        for exact in self.exact_domains:
            if domain == exact:
                return exact
        for suffix in self.wildcard_suffixes:
            # Wildcard *.example.com matches subdomains only, not apex example.com.
            if domain.endswith("." + suffix) and len(domain) > len(suffix) + 1:
                return f"*.{suffix}"
        return None


def _compile_rules(entries: Sequence[str]) -> _RuleSet:
    networks: list[IPNetwork] = []
    exact_domains: list[str] = []
    wildcard_suffixes: list[str] = []

    for entry in entries:
        raw = entry.strip()
        if not raw:
            continue
        if raw.startswith("-"):
            raise ScopeError(f"Scope rule must not start with '-': {entry!r}")

        if raw.startswith("*."):
            suffix = raw[2:].lower().rstrip(".")
            if not _validate_domain_labels(suffix):
                raise ScopeError(f"Invalid wildcard domain rule: {entry!r}")
            wildcard_suffixes.append(suffix)
            continue

        if "*" in raw:
            raise ScopeError(f"Unsupported wildcard placement in scope rule: {entry!r}")

        if "/" in raw:
            try:
                networks.append(_normalize_network(raw))
                continue
            except ValueError as exc:
                raise ScopeError(f"Invalid CIDR scope rule: {entry!r}") from exc

        cleaned = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
        try:
            ip = normalize_ip(cleaned)
            prefix = 32 if ip.version == 4 else 128
            networks.append(ipaddress.ip_network((str(ip), prefix), strict=False))
            continue
        except ValueError:
            pass

        domain = cleaned.lower().rstrip(".")
        if domain.startswith(".") or not _validate_domain_labels(domain):
            raise ScopeError(f"Invalid domain scope rule: {entry!r}")
        exact_domains.append(domain)

    return _RuleSet(
        networks=tuple(networks),
        exact_domains=tuple(exact_domains),
        wildcard_suffixes=tuple(wildcard_suffixes),
    )


class ScopeAllowlist:
    """Fail-closed allowlist/denylist validator with post-DNS IP enforcement."""

    def __init__(
        self,
        allow: Sequence[str],
        exclude: Sequence[str] = (),
        *,
        resolver: Resolver | None = None,
    ) -> None:
        self._allow_raw = tuple(e.strip() for e in allow if e.strip())
        self._exclude_raw = tuple(e.strip() for e in exclude if e.strip())
        self._allow = _compile_rules(self._allow_raw)
        self._exclude = _compile_rules(self._exclude_raw)
        self._resolver = resolver or _default_resolver

    @property
    def allow_rules(self) -> tuple[str, ...]:
        return self._allow_raw

    @property
    def exclude_rules(self) -> tuple[str, ...]:
        return self._exclude_raw

    @property
    def is_empty(self) -> bool:
        return self._allow.is_empty

    def require_non_empty(self) -> None:
        """Fail closed during CLI startup when no scope rules are configured."""
        if self.is_empty:
            raise ScopeError("Scope allowlist is empty; refusing to operate (C1 fail-closed).")

    def is_host_excluded(self, host: str) -> bool:
        """Return True if `host` matches an explicit exclude domain or IP rule."""
        try:
            token = _normalize_host_token(host)
        except ScopeError:
            return True
        try:
            ip = normalize_ip(token)
        except ValueError:
            ip = None
        if ip is not None:
            return self._exclude.match_ip(ip) is not None
        if not _validate_domain_labels(token):
            return True
        return self._exclude.match_domain(token) is not None

    def is_host_explicitly_allowed(self, host: str) -> bool:
        """Return True only if `host` matches an explicit domain/IP allow rule (not via DNS fallback).

        Used by FR-12 strict vhost replay so an out-of-scope tenant domain sharing
        an in-scope IP is not replayed when `allow_host_header_on_scoped_ip=False`.
        """
        if self._allow.is_empty:
            return False
        try:
            token = _normalize_host_token(host)
        except ScopeError:
            return False
        try:
            ip = normalize_ip(token)
        except ValueError:
            ip = None
        if ip is not None:
            if self._exclude.match_ip(ip) is not None:
                return False
            return self._allow.match_ip(ip) is not None
        if not _validate_domain_labels(token):
            return False
        if self._exclude.match_domain(token) is not None:
            return False
        return self._allow.match_domain(token) is not None

    def check_cidr(self, cidr: str) -> tuple[ScopeDecision, tuple[str, ...]]:
        """Validate a CIDR scan target against allow/exclude networks.

        Returns `(decision, nmap_excludes)` where `nmap_excludes` lists any
        explicit IP/CIDR exclude rules that overlap the target CIDR so Nmap
        can be invoked with `--exclude <list>` (preserving C1 without blocking
        valid `/24 --exclude .1` scans).
        """
        if self._allow.is_empty:
            return (
                ScopeDecision(
                    target=cidr,
                    resolved_ip=None,
                    allowed=False,
                    rule_matched="empty_scope_fail_closed",
                    reason="Scope allowlist is empty",
                ),
                (),
            )
        try:
            net = _normalize_network(cidr)
        except ValueError as exc:
            return (
                ScopeDecision(
                    target=cidr,
                    resolved_ip=None,
                    allowed=False,
                    rule_matched="invalid_target",
                    reason=f"Invalid CIDR target {cidr!r}: {exc}",
                ),
                (),
            )

        # Target CIDR must be completely contained within at least one allow network.
        matched_allow: str | None = None
        for allow_net in self._allow.networks:
            if allow_net.version == net.version and net.subnet_of(allow_net):
                matched_allow = str(allow_net)
                break
        if matched_allow is None:
            return (
                ScopeDecision(
                    target=cidr,
                    resolved_ip=str(net.network_address),
                    allowed=False,
                    rule_matched="default_deny",
                    reason=f"CIDR {net} is not contained within any allowlist network",
                ),
                (),
            )

        # If target CIDR is entirely inside an exclude network, deny outright.
        overlapping_excludes: list[str] = []
        for excl_net in self._exclude.networks:
            if excl_net.version != net.version:
                continue
            if net.subnet_of(excl_net):
                return (
                    ScopeDecision(
                        target=cidr,
                        resolved_ip=str(net.network_address),
                        allowed=False,
                        rule_matched=f"exclude:{excl_net}",
                        reason=f"CIDR {net} is completely excluded by {excl_net}",
                    ),
                    (),
                )
            if net.overlaps(excl_net):
                overlapping_excludes.append(str(excl_net))

        return (
            ScopeDecision(
                target=cidr,
                resolved_ip=str(net),
                allowed=True,
                rule_matched=f"allow:{matched_allow}",
                reason=f"CIDR {net} contained in allow rule {matched_allow}",
            ),
            tuple(overlapping_excludes),
        )

    def check_target(
        self,
        target: str,
        *,
        resolver: Resolver | None = None,
    ) -> ScopeDecision:
        """Validate an IP or hostname at use time (exclude wins; fail-closed)."""
        if self._allow.is_empty:
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched="empty_scope_fail_closed",
                reason="Scope allowlist is empty",
            )

        try:
            host = _normalize_host_token(target)
        except ScopeError as exc:
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched="invalid_target",
                reason=str(exc),
            )

        # Direct IP literal path.
        try:
            ip = normalize_ip(host)
        except ValueError:
            ip = None

        if ip is not None:
            ip_str = str(ip)
            excl = self._exclude.match_ip(ip)
            if excl is not None:
                return ScopeDecision(
                    target=target,
                    resolved_ip=ip_str,
                    allowed=False,
                    rule_matched=f"exclude:{excl}",
                    reason=f"IP {ip_str} matched exclude rule {excl}",
                )
            matched = self._allow.match_ip(ip)
            if matched is not None:
                return ScopeDecision(
                    target=target,
                    resolved_ip=ip_str,
                    allowed=True,
                    rule_matched=f"allow:{matched}",
                    reason=f"IP {ip_str} matched allow rule {matched}",
                )
            return ScopeDecision(
                target=target,
                resolved_ip=ip_str,
                allowed=False,
                rule_matched="default_deny",
                reason=f"IP {ip_str} is not in allowlist",
            )

        # Hostname path.
        if not _validate_domain_labels(host):
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched="invalid_target",
                reason=f"Invalid hostname: {target!r}",
            )

        excl_domain = self._exclude.match_domain(host)
        if excl_domain is not None:
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched=f"exclude:{excl_domain}",
                reason=f"Domain {host} matched exclude rule {excl_domain}",
            )

        domain_allow = self._allow.match_domain(host)
        resolve_fn = resolver or self._resolver
        try:
            raw_ips = resolve_fn(host)
        except OSError as exc:
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched="dns_resolution_failed",
                reason=f"DNS resolution failed for {host}: {exc}",
            )

        if not raw_ips:
            return ScopeDecision(
                target=target,
                resolved_ip=None,
                allowed=False,
                rule_matched="dns_resolution_failed",
                reason=f"DNS returned no addresses for {host}",
            )

        resolved_ips: list[IPAddress] = []
        for raw_ip in raw_ips:
            try:
                resolved_ips.append(normalize_ip(raw_ip))
            except ValueError:
                return ScopeDecision(
                    target=target,
                    resolved_ip=raw_ip,
                    allowed=False,
                    rule_matched="invalid_resolved_ip",
                    reason=f"Resolver returned invalid IP {raw_ip!r} for {host}",
                )

        first_ip_str = str(resolved_ips[0])
        matched_ip_rule: str | None = None

        for rip in resolved_ips:
            rip_str = str(rip)
            excl_ip = self._exclude.match_ip(rip)
            if excl_ip is not None:
                return ScopeDecision(
                    target=target,
                    resolved_ip=rip_str,
                    allowed=False,
                    rule_matched=f"exclude:{excl_ip}",
                    reason=f"Hostname {host} resolved to excluded IP {rip_str} ({excl_ip})",
                )

            ip_allow = self._allow.match_ip(rip)
            if domain_allow is not None:
                # Guard against DNS rebinding to non-global IPs not explicitly allowlisted.
                if not rip.is_global and ip_allow is None:
                    return ScopeDecision(
                        target=target,
                        resolved_ip=rip_str,
                        allowed=False,
                        rule_matched="dns_rebinding_non_global",
                        reason=(
                            f"Hostname {host} resolved to non-global IP {rip_str} "
                            "not explicitly allowlisted"
                        ),
                    )
            else:
                if ip_allow is None:
                    return ScopeDecision(
                        target=target,
                        resolved_ip=rip_str,
                        allowed=False,
                        rule_matched="default_deny",
                        reason=(
                            f"Hostname {host} (not in domain allowlist) resolved to "
                            f"non-allowlisted IP {rip_str}"
                        ),
                    )
                matched_ip_rule = matched_ip_rule or ip_allow

        if domain_allow is not None:
            return ScopeDecision(
                target=target,
                resolved_ip=first_ip_str,
                allowed=True,
                rule_matched=f"allow:{domain_allow}",
                reason=f"Domain {host} matched {domain_allow} (resolved {first_ip_str})",
            )

        return ScopeDecision(
            target=target,
            resolved_ip=first_ip_str,
            allowed=True,
            rule_matched=f"allow:{matched_ip_rule}",
            reason=f"All resolved IPs for {host} matched allowlist (first: {first_ip_str})",
        )

    def check_url(
        self,
        url: str,
        *,
        resolver: Resolver | None = None,
    ) -> ScopeDecision:
        """Extract host from an HTTP(S)/WS(S) URL and enforce scope."""
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            return ScopeDecision(
                target=url,
                resolved_ip=None,
                allowed=False,
                rule_matched="invalid_url",
                reason=str(exc),
            )

        if parts.scheme.lower() not in _ALLOWED_URL_SCHEMES or not parts.hostname:
            return ScopeDecision(
                target=url,
                resolved_ip=None,
                allowed=False,
                rule_matched="invalid_url",
                reason=f"Unsupported URL scheme or missing host: {url!r}",
            )

        try:
            _ = parts.port  # Validates port syntax (raises ValueError on bad port).
        except ValueError as exc:
            return ScopeDecision(
                target=url,
                resolved_ip=None,
                allowed=False,
                rule_matched="invalid_url",
                reason=f"Invalid port in URL: {exc}",
            )

        decision = self.check_target(parts.hostname, resolver=resolver)
        return ScopeDecision(
            target=url,
            resolved_ip=decision.resolved_ip,
            allowed=decision.allowed,
            rule_matched=decision.rule_matched,
            reason=decision.reason,
        )
