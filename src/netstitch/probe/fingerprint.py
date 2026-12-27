"""Active protocol fingerprinting (FR-10, C1, C2, C3)."""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import ssl
import struct
from collections.abc import Callable
from dataclasses import dataclass

from netstitch.graph.repo import AssetGraph
from netstitch.models import ParsedSan
from netstitch.scope import ScopeAllowlist
from netstitch.scope.matcher import Resolver

from .ratelimit import TrafficGovernor

WEB_SCHEMES = frozenset({"http", "https", "h2", "h2c", "ws", "wss"})

_HTTP_STATUS_RE = re.compile(rb"^HTTP/1\.[01]\s+(\d{3})\b")
_H2C_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
_MAX_READ_BYTES = 8192

CertSanExtractor = Callable[[bytes], tuple[ParsedSan, ...]]


def extract_sans_from_der(der_bytes: bytes) -> tuple[ParsedSan, ...]:
    """Extract DNS/IP SANs (with CN fallback) from DER X.509 cert bytes.

    Uses optional `cryptography` package when installed; returns () otherwise
    because Python stdlib returns {} from getpeercert(False) under CERT_NONE.
    """
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return ()

    try:
        cert = x509.load_der_x509_certificate(der_bytes)
    except ValueError:
        return ()

    sans: list[ParsedSan] = []
    seen: set[tuple[str, str]] = set()
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for dns in ext.value.get_values_for_type(x509.DNSName):
            cleaned = dns.strip().lower().rstrip(".")
            if cleaned and ("dns", cleaned) not in seen:
                seen.add(("dns", cleaned))
                sans.append(ParsedSan(value=cleaned, kind="dns", is_wildcard=cleaned.startswith("*.")))
        for ip_obj in ext.value.get_values_for_type(x509.IPAddress):
            ip_str = str(ip_obj)
            if ("ip", ip_str) not in seen:
                seen.add(("ip", ip_str))
                sans.append(ParsedSan(value=ip_str, kind="ip", is_wildcard=False))
    except x509.ExtensionNotFound:
        pass

    if not sans:
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            val = str(attr.value).strip().lower().rstrip(".")
            if val and ("cn", val) not in seen:
                seen.add(("cn", val))
                sans.append(ParsedSan(value=val, kind="cn", is_wildcard=val.startswith("*.")))

    return tuple(sans)


@dataclass(frozen=True, slots=True)
class FingerprintResult:
    """Result of actively fingerprinting a single host:port."""

    target: str
    resolved_ip: str | None
    port: int
    verified: str  # 'http'|'https'|'h2'|'h2c'|'ws'|'wss'|'non-http'|'unknown'
    status_code: int | None = None
    alpn: str | None = None
    sans: tuple[ParsedSan, ...] = ()
    method_used: str | None = None
    connection_error: str | None = None
    denied_by_scope: bool = False


def _is_ip_literal(value: str) -> bool:
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _format_host_header(host: str, port: int, *, use_tls: bool) -> str:
    cleaned = host.strip()
    if ":" in cleaned and not cleaned.startswith("["):
        cleaned = f"[{cleaned}]"
    default_port = 443 if use_tls else 80
    return cleaned if port == default_port else f"{cleaned}:{port}"


def _open_tcp(ip: str, port: int, timeout: float) -> socket.socket:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except OSError:
        sock.close()
        raise
    return sock


def _read_some(sock: socket.socket) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < _MAX_READ_BYTES:
        try:
            chunk = sock.recv(min(4096, _MAX_READ_BYTES - total))
        except (TimeoutError, socket.timeout):
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if b"\r\n\r\n" in b"".join(chunks):
            break
    return b"".join(chunks)


def _parse_http_status(raw: bytes) -> int | None:
    match = _HTTP_STATUS_RE.match(raw)
    return int(match.group(1)) if match else None


def _is_h2_settings_frame(raw: bytes) -> bool:
    if len(raw) < 9:
        return False
    length = int.from_bytes(raw[0:3], "big")
    frame_type = raw[3]
    flags = raw[4]
    stream_id = struct.unpack("!I", raw[5:9])[0] & 0x7FFFFFFF
    return frame_type == 0x04 and stream_id == 0 and flags in (0x00, 0x01) and length <= 16384


def _build_ws_upgrade_request(host_header: str, path: str) -> bytes:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: NetStitch/0.4\r\n\r\n"
    ).encode("ascii")


def _try_tls_probe(
    ip: str,
    port: int,
    *,
    host_header_name: str,
    sni: str | None,
    timeout: float,
    probe_ws: bool,
    ws_path: str,
    cert_san_extractor: CertSanExtractor | None,
) -> tuple[FingerprintResult | None, str | None]:
    ctx = ssl.create_default_context()
    # FR-10: accept self-signed/expired/mismatched certs for active fingerprinting.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:  # pragma: no cover
        pass

    raw_sock = None
    tls_sock = None
    try:
        raw_sock = _open_tcp(ip, port, timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni)
        raw_sock = None  # owned by tls_sock
        alpn = tls_sock.selected_alpn_protocol()

        sans: tuple[ParsedSan, ...] = ()
        if cert_san_extractor is not None:
            der = tls_sock.getpeercert(binary_form=True)
            if der:
                sans = cert_san_extractor(der)

        if alpn == "h2":
            return (
                FingerprintResult(
                    target=host_header_name,
                    resolved_ip=ip,
                    port=port,
                    verified="h2",
                    alpn=alpn,
                    sans=sans,
                    method_used="tls_alpn",
                ),
                None,
            )

        host_hdr = _format_host_header(host_header_name, port, use_tls=True)
        req = (
            f"HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\n"
            "Connection: close\r\nUser-Agent: NetStitch/0.4\r\n\r\n"
        ).encode("ascii")
        tls_sock.sendall(req)
        resp = _read_some(tls_sock)
        status = _parse_http_status(resp)
        if status is not None:
            if probe_ws:
                ws_status = _probe_websocket(
                    ip, port, host_hdr=host_hdr, ws_path=ws_path, use_tls=True, sni=sni, timeout=timeout
                )
                if ws_status == 101:
                    return (
                        FingerprintResult(
                            target=host_header_name,
                            resolved_ip=ip,
                            port=port,
                            verified="wss",
                            status_code=101,
                            alpn=alpn,
                            sans=sans,
                            method_used="ws_upgrade",
                        ),
                        None,
                    )
            return (
                FingerprintResult(
                    target=host_header_name,
                    resolved_ip=ip,
                    port=port,
                    verified="https",
                    status_code=status,
                    alpn=alpn,
                    sans=sans,
                    method_used="tls_head",
                ),
                None,
            )
        return (
            FingerprintResult(
                target=host_header_name,
                resolved_ip=ip,
                port=port,
                verified="non-http",
                alpn=alpn,
                sans=sans,
                method_used="tls_non_http",
            ),
            None,
        )
    except ssl.SSLError:
        return None, None
    except OSError as exc:
        return None, f"{type(exc).__name__}: {exc}"
    finally:
        if tls_sock is not None:
            tls_sock.close()
        if raw_sock is not None:
            raw_sock.close()


def _probe_websocket(
    ip: str,
    port: int,
    *,
    host_hdr: str,
    ws_path: str,
    use_tls: bool,
    sni: str | None,
    timeout: float,
) -> int | None:
    sock = None
    try:
        sock = _open_tcp(ip, port, timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=sni)
        sock.sendall(_build_ws_upgrade_request(host_hdr, ws_path))
        return _parse_http_status(_read_some(sock))
    except OSError:
        return None
    finally:
        if sock is not None:
            sock.close()


def _send_plaintext_http_probe(
    ip: str,
    port: int,
    method: str,
    path: str,
    host_hdr: str,
    timeout: float,
) -> tuple[int | None, bytes, str | None]:
    sock = None
    try:
        sock = _open_tcp(ip, port, timeout)
        req = (
            f"{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\n"
            "Connection: close\r\nUser-Agent: NetStitch/0.4\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        raw = _read_some(sock)
        return _parse_http_status(raw), raw, None
    except OSError as exc:
        return None, b"", f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            sock.close()


def _try_h2c_probe(ip: str, port: int, timeout: float) -> tuple[bool, str | None]:
    sock = None
    try:
        sock = _open_tcp(ip, port, timeout)
        sock.sendall(_H2C_PREFACE)
        raw = _read_some(sock)
        return _is_h2_settings_frame(raw), None
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            sock.close()


def fingerprint_port(
    target: str,
    port: int,
    *,
    scope: ScopeAllowlist,
    graph: AssetGraph | None = None,
    governor: TrafficGovernor | None = None,
    resolver: Resolver | None = None,
    guess_hint: str | None = None,
    sni: str | None = None,
    timeout: float = 3.0,
    probe_ws: bool = False,
    ws_path: str = "/",
    cert_san_extractor: CertSanExtractor | None = None,
) -> FingerprintResult:
    """Actively classify a host:port strictly within C1 scope and C2 rate limits."""
    decision = scope.check_target(target, resolver=resolver)
    if graph is not None:
        graph.record_scope_check(decision, action="probe")
    if not decision.allowed or decision.resolved_ip is None:
        if graph is not None:
            graph.record_change(
                f"out_of_scope_seen:probe:{target}:{port}",
                "out_of_scope_seen",
                f"{target}:{port}",
                detail={"action": "probe", "reason": decision.reason},
            )
        return FingerprintResult(
            target=target,
            resolved_ip=decision.resolved_ip,
            port=port,
            verified="unknown",
            connection_error=decision.reason,
            denied_by_scope=True,
        )

    ip = decision.resolved_ip
    effective_sni = sni if sni else (None if _is_ip_literal(target) else target)
    active_gov = governor or TrafficGovernor()
    san_extractor = cert_san_extractor if cert_san_extractor is not None else extract_sans_from_der

    def _run_probes() -> FingerprintResult:
        conn_err: str | None = None
        saw_bytes = False

        # Prefer TLS first if guessed https or on standard TLS port.
        try_tls_first = guess_hint == "https" or port in (443, 2376, 4443, 6443, 8443, 9443, 10250, 10443)
        if try_tls_first:
            tls_res, tls_err = _try_tls_probe(
                ip,
                port,
                host_header_name=target,
                sni=effective_sni,
                timeout=timeout,
                probe_ws=probe_ws,
                ws_path=ws_path,
                cert_san_extractor=san_extractor,
            )
            if tls_res is not None:
                return tls_res
            conn_err = tls_err

        host_hdr = _format_host_header(target, port, use_tls=False)

        # Plaintext HTTP: OPTIONS * with fallback to HEAD / and GET /.
        for method, path in (("OPTIONS", "*"), ("HEAD", "/"), ("GET", "/")):
            status, raw, err = _send_plaintext_http_probe(ip, port, method, path, host_hdr, timeout)
            if raw:
                saw_bytes = True
            if status is not None:
                if probe_ws:
                    ws_status = _probe_websocket(
                        ip, port, host_hdr=host_hdr, ws_path=ws_path, use_tls=False, sni=None, timeout=timeout
                    )
                    if ws_status == 101:
                        return FingerprintResult(
                            target=target,
                            resolved_ip=ip,
                            port=port,
                            verified="ws",
                            status_code=101,
                            method_used="ws_upgrade",
                        )
                return FingerprintResult(
                    target=target,
                    resolved_ip=ip,
                    port=port,
                    verified="http",
                    status_code=status,
                    method_used=f"{method.lower()}_{path}",
                )
            if err is not None:
                conn_err = err
                # If refused immediately, avoid redundant retries.
                if "ConnectionRefused" in err or "WinError 10061" in err:
                    return FingerprintResult(
                        target=target,
                        resolved_ip=ip,
                        port=port,
                        verified="unknown",
                        connection_error=err,
                    )

        # Cleartext HTTP/2 prior-knowledge preface (h2c).
        is_h2c, h2c_err = _try_h2c_probe(ip, port, timeout)
        if is_h2c:
            return FingerprintResult(
                target=target,
                resolved_ip=ip,
                port=port,
                verified="h2c",
                method_used="h2c_preface",
            )
        if h2c_err and not saw_bytes:
            conn_err = h2c_err

        # If TLS wasn't tried first and socket responded with non-HTTP bytes, try TLS once.
        if not try_tls_first:
            tls_res, tls_err = _try_tls_probe(
                ip,
                port,
                host_header_name=target,
                sni=effective_sni,
                timeout=timeout,
                probe_ws=probe_ws,
                ws_path=ws_path,
                cert_san_extractor=san_extractor,
            )
            if tls_res is not None:
                return tls_res
            if tls_err and not saw_bytes:
                conn_err = tls_err

        if saw_bytes:
            return FingerprintResult(
                target=target,
                resolved_ip=ip,
                port=port,
                verified="non-http",
                method_used="tcp_banner",
            )
        return FingerprintResult(
            target=target,
            resolved_ip=ip,
            port=port,
            verified="unknown",
            connection_error=conn_err or "no_response",
        )

    with active_gov.acquire(ip):
        return _run_probes()
