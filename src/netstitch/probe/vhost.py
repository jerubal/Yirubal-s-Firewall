"""SNI-aware vhost seeding & replay with baseline noise normalization (FR-12, C1, C2, C3)."""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from netstitch.graph.repo import AssetGraph
from netstitch.scope import ScopeAllowlist
from netstitch.scope.matcher import Resolver

from .ratelimit import TrafficGovernor

_MAX_RESPONSE_BYTES = 65536
_DEFAULT_CANDIDATE_CAP = 50

_VOLATILE_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # ISO-8601 timestamps
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<TS>"),
    # UUID v1-v5
    (re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "<UUID>"),
    # Long hex tokens (request IDs, nonces)
    (re.compile(r"\b[0-9a-fA-F]{16,64}\b"), "<HEX>"),
    # Unix epoch timestamps (10-13 digits)
    (re.compile(r"\b1[6-9]\d{8,11}\b"), "<EPOCH>"),
)

_VOLATILE_HEADERS = frozenset(
    {
        "date",
        "etag",
        "last-modified",
        "age",
        "set-cookie",
        "x-request-id",
        "x-correlation-id",
        "x-trace-id",
        "cf-ray",
        "server-timing",
        "content-length",
    }
)


@dataclass(frozen=True, slots=True)
class RawHttpResponse:
    status_code: int
    headers: dict[str, str]
    body: str


@dataclass(frozen=True, slots=True)
class NormalizedResponse:
    status_code: int
    stable_headers: tuple[tuple[str, str], ...]
    normalized_length: int
    digest: str


@dataclass(frozen=True, slots=True)
class VhostReplayResult:
    port_id: int
    tested: int
    skipped_wildcard: int
    skipped_scope: int
    discovered_vhosts: tuple[str, ...]


VhostFetcher = Callable[[str, int, str, bool], RawHttpResponse | None]


def _scrub_volatile_tokens(text: str) -> str:
    out = text
    for pattern, placeholder in _VOLATILE_TOKEN_PATTERNS:
        out = pattern.sub(placeholder, out)
    return out


def compute_dynamic_line_mask(baseline_a: str, baseline_b: str) -> frozenset[str]:
    """Identify lines that changed between two baseline fetches of the default vhost."""
    lines_a = {_scrub_volatile_tokens(ln.strip()) for ln in baseline_a.splitlines() if ln.strip()}
    lines_b = {_scrub_volatile_tokens(ln.strip()) for ln in baseline_b.splitlines() if ln.strip()}
    return frozenset(lines_a.symmetric_difference(lines_b))


def normalize_response(
    resp: RawHttpResponse,
    *,
    dynamic_lines: frozenset[str] = frozenset(),
) -> NormalizedResponse:
    """Compute a noise-normalized structural digest for vhost comparison."""
    stable_hdrs = tuple(
        sorted(
            (k.lower(), _scrub_volatile_tokens(v.strip()))
            for k, v in resp.headers.items()
            if k.lower() not in _VOLATILE_HEADERS
        )
    )
    scrubbed_lines = [
        cleaned
        for ln in resp.body.splitlines()
        if (cleaned := _scrub_volatile_tokens(ln.strip())) and cleaned not in dynamic_lines
    ]
    canonical_body = "\n".join(scrubbed_lines)
    hasher = hashlib.sha256()
    hasher.update(f"{resp.status_code}\n".encode("utf-8"))
    for hk, hv in stable_hdrs:
        hasher.update(f"{hk}:{hv}\n".encode("utf-8"))
    hasher.update(canonical_body.encode("utf-8"))
    return NormalizedResponse(
        status_code=resp.status_code,
        stable_headers=stable_hdrs,
        normalized_length=len(canonical_body.encode("utf-8")),
        digest=hasher.hexdigest(),
    )


def is_material_difference(
    baseline: NormalizedResponse,
    candidate: NormalizedResponse,
) -> bool:
    """Return True if candidate differs materially from normalized baseline."""
    if candidate.status_code != baseline.status_code:
        return True
    return candidate.digest != baseline.digest


def _default_vhost_fetch(
    ip: str,
    port: int,
    vhost: str,
    use_tls: bool,
    *,
    timeout: float = 3.0,
) -> RawHttpResponse | None:
    default_port = 443 if use_tls else 80
    host_display = f"[{ip}]" if (":" in ip and not vhost) else (vhost or ip)
    host_header = host_display if port == default_port else f"{host_display}:{port}"
    req = (
        f"GET / HTTP/1.1\r\nHost: {host_header}\r\n"
        "Connection: close\r\nUser-Agent: NetStitch/0.4\r\n\r\n"
    ).encode("ascii", errors="replace")

    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    sock: socket.socket | ssl.SSLSocket = raw_sock
    try:
        raw_sock.connect((ip, port))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sni = vhost if vhost else None
            sock = ctx.wrap_socket(raw_sock, server_hostname=sni)
        sock.sendall(req)

        chunks: list[bytes] = []
        total = 0
        while total < _MAX_RESPONSE_BYTES:
            try:
                data = sock.recv(min(4096, _MAX_RESPONSE_BYTES - total))
            except (TimeoutError, socket.timeout):
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
        raw = b"".join(chunks)
    except OSError:
        return None
    finally:
        sock.close()

    if b"\r\n\r\n" in raw:
        head, body_bytes = raw.split(b"\r\n\r\n", 1)
    elif b"\n\n" in raw:
        head, body_bytes = raw.split(b"\n\n", 1)
    else:
        return None

    head_lines = head.decode("iso-8859-1", errors="replace").splitlines()
    if not head_lines:
        return None
    parts = head_lines[0].split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        return None
    try:
        status_code = int(parts[1])
    except ValueError:
        return None

    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    body = body_bytes.decode("utf-8", errors="replace")
    return RawHttpResponse(status_code=status_code, headers=headers, body=body)


def replay_vhosts_for_port(
    graph: AssetGraph,
    port_id: int,
    *,
    scope: ScopeAllowlist,
    governor: TrafficGovernor | None = None,
    resolver: Resolver | None = None,
    fetcher: VhostFetcher | None = None,
    candidate_cap: int = _DEFAULT_CANDIDATE_CAP,
    allow_host_header_on_scoped_ip: bool = False,
    enqueue_handoffs: bool = True,
) -> VhostReplayResult:
    """Replay SAN/PTR/Host-header candidate vhosts against a single open web port."""
    with graph._lock:
        port_row = graph.conn.execute(
            """
            SELECT p.id, p.portid, p.guess_scheme, p.verified, h.addr
            FROM port p JOIN host h ON h.id = p.host_id
            WHERE p.id = ?
            """,
            (port_id,),
        ).fetchone()
        if port_row is None:
            raise ValueError(f"Unknown port_id: {port_id}")

        vhost_rows = graph.conn.execute(
            """
            SELECT id, name, source, is_wildcard
            FROM vhost
            WHERE port_id = ? AND name != ''
            ORDER BY name ASC
            """,
            (port_id,),
        ).fetchall()

    addr = str(port_row["addr"])
    port_num = int(port_row["portid"])
    scheme = str(port_row["verified"] or port_row["guess_scheme"] or "http")
    use_tls = scheme in ("https", "h2", "wss")

    ip_decision = scope.check_target(addr, resolver=resolver)
    graph.record_scope_check(ip_decision, action="vhost")
    if not ip_decision.allowed or ip_decision.resolved_ip is None:
        return VhostReplayResult(port_id, 0, 0, len(vhost_rows), ())

    target_ip = ip_decision.resolved_ip
    active_gov = governor or TrafficGovernor()
    fetch_fn: VhostFetcher = fetcher or _default_vhost_fetch

    # Double-fetch default baseline to build dynamic-line mask.
    with active_gov.acquire(target_ip):
        base_a = fetch_fn(target_ip, port_num, "", use_tls)
    with active_gov.acquire(target_ip):
        base_b = fetch_fn(target_ip, port_num, "", use_tls)
    if base_a is None or base_b is None:
        return VhostReplayResult(port_id, 0, 0, 0, ())

    dynamic_mask = compute_dynamic_line_mask(base_a.body, base_b.body)
    baseline_norm = normalize_response(base_a, dynamic_lines=dynamic_mask)

    tested = 0
    skipped_wildcard = 0
    skipped_scope = 0
    discovered: list[str] = []

    for row in vhost_rows:
        if tested >= candidate_cap:
            break
        name = str(row["name"])
        if int(row["is_wildcard"]) == 1 or name.startswith("*."):
            skipped_wildcard += 1
            continue

        # C1 hard rule: explicit exclude always wins, even on an in-scope IP.
        if scope.is_host_excluded(name):
            skipped_scope += 1
            from netstitch.models import ScopeDecision

            excl_dec = ScopeDecision(
                target=name,
                resolved_ip=None,
                allowed=False,
                rule_matched="exclude:vhost_host_header",
                reason=f"Hostname {name} matched an explicit exclude rule",
            )
            graph.record_scope_check(excl_dec, action="vhost")
            graph.record_change(
                f"out_of_scope_seen:vhost:{addr}:{port_num}:{name}",
                "out_of_scope_seen",
                f"{name}@{addr}:{port_num}",
                detail={"action": "vhost", "reason": excl_dec.reason},
            )
            continue

        if not allow_host_header_on_scoped_ip:
            if not scope.is_host_explicitly_allowed(name):
                skipped_scope += 1
                from netstitch.models import ScopeDecision

                denied_dec = ScopeDecision(
                    target=name,
                    resolved_ip=None,
                    allowed=False,
                    rule_matched="strict_vhost_domain_deny",
                    reason=f"Hostname {name} is not explicitly allowlisted for strict vhost replay",
                )
                graph.record_scope_check(denied_dec, action="vhost")
                graph.record_change(
                    f"out_of_scope_seen:vhost:{addr}:{port_num}:{name}",
                    "out_of_scope_seen",
                    f"{name}@{addr}:{port_num}",
                    detail={"action": "vhost", "reason": denied_dec.reason},
                )
                continue
            cand_decision = scope.check_target(name, resolver=resolver)
            graph.record_scope_check(cand_decision, action="vhost")
            if not cand_decision.allowed:
                skipped_scope += 1
                graph.record_change(
                    f"out_of_scope_seen:vhost:{addr}:{port_num}:{name}",
                    "out_of_scope_seen",
                    f"{name}@{addr}:{port_num}",
                    detail={"action": "vhost", "reason": cand_decision.reason},
                )
                continue

        with active_gov.acquire(target_ip):
            cand_resp = fetch_fn(target_ip, port_num, name, use_tls)
        tested += 1
        if cand_resp is None:
            continue

        cand_norm = normalize_response(cand_resp, dynamic_lines=dynamic_mask)
        if is_material_difference(baseline_norm, cand_norm):
            discovered.append(name)
            graph.upsert_endpoint(
                port_id,
                int(row["id"]),
                "GET",
                "/",
                status_code=cand_norm.status_code,
                digest=cand_norm.digest,
            )
            if enqueue_handoffs:
                url_host = f"[{target_ip}]" if ":" in target_ip else target_ip
                url = f"{'https' if use_tls else 'http'}://{url_host}:{port_num}/"
                graph.enqueue_handoff(port_id, url, vhost=name)

    return VhostReplayResult(
        port_id=port_id,
        tested=tested,
        skipped_wildcard=skipped_wildcard,
        skipped_scope=skipped_scope,
        discovered_vhosts=tuple(discovered),
    )
