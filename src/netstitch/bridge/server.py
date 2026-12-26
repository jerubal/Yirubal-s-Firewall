"""Authenticated localhost HTTP/JSON bridge server (FR-8, §5.2)."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import threading
from collections.abc import Callable, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from netstitch.graph.repo import AssetGraph
from netstitch.graph.schema import SCHEMA_VERSION
from netstitch.provenance import get_endpoint_provenance, list_provenance
from netstitch.scope import ScopeAllowlist, ScopeError, validate_nmap_target, validate_port_list
from netstitch.scope.matcher import Resolver, normalize_ip

MAX_BODY_BYTES = 1_048_576
_VALID_CHANGE_KINDS = frozenset(
    {
        "new_host",
        "gone_host",
        "new_port",
        "gone_port",
        "new_endpoint",
        "gone_endpoint",
        "service_version_changed",
        "new_vhost",
        "asymmetric_finding",
        "out_of_scope_seen",
    }
)

ObserveCallback = Callable[[str, tuple[int, ...], str, str | None], None]


def is_loopback_host(bind_host: str) -> bool:
    """Return True if bind_host resolves strictly to loopback."""
    cleaned = bind_host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned == "localhost":
        return True
    try:
        return normalize_ip(cleaned).is_loopback
    except ValueError:
        return False


def _strip_host_port(host_header: str) -> str:
    raw = host_header.strip().lower()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end != -1 else raw
    if raw.count(":") == 1:
        return raw.rsplit(":", 1)[0]
    return raw


def _compute_origin_scope(url: str, vhost: str) -> tuple[str, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower() or "http"
    port = parts.port
    default_port = 443 if scheme in ("https", "wss") else 80
    host = vhost.strip().lower().rstrip(".") if vhost.strip() else (parts.hostname or "")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port is not None and port != default_port:
        origin = f"{scheme}://{host}:{port}/"
    else:
        origin = f"{scheme}://{host}/"
    return scheme, origin


def write_token_file(token_file: str | Path, token: str) -> Path:
    """Persist the per-run bearer token with mode 0600 (NFR-6)."""
    path = Path(token_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class BridgeServer:
    """Authenticated loopback bridge exposing the SRS v0.4 §5.2 API contract."""

    def __init__(
        self,
        graph: AssetGraph,
        scope: ScopeAllowlist,
        *,
        bind: str = "127.0.0.1",
        port: int = 8765,
        lease_seconds: int = 60,
        token: str | None = None,
        token_file: str | Path | None = None,
        allow_remote_bind: bool = False,
        allowed_hosts: Sequence[str] = (),
        on_observe: ObserveCallback | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        cleaned_bind = bind.strip()
        if cleaned_bind.startswith("[") and cleaned_bind.endswith("]"):
            cleaned_bind = cleaned_bind[1:-1]

        self.is_loopback = is_loopback_host(cleaned_bind)
        if not self.is_loopback and not allow_remote_bind:
            raise ValueError(
                f"Refusing non-loopback bridge bind {bind!r} without allow_remote_bind=True (FR-8 / NFR-6)."
            )

        self.graph = graph
        self.scope = scope
        self.bind = cleaned_bind
        self.lease_seconds = max(1, int(lease_seconds))
        self.token = token or secrets.token_urlsafe(32)
        self.token_file_path: Path | None = None
        if token_file is not None:
            self.token_file_path = write_token_file(token_file, self.token)
        self.on_observe = on_observe
        self.resolver = resolver
        self._observed_lock = threading.Lock()
        self._observed_keys: set[tuple[str, tuple[int, ...]]] = set()
        self._allow_remote_bind = allow_remote_bind

        default_hosts = {"127.0.0.1", "localhost", "::1", cleaned_bind.lower()}
        for h in allowed_hosts:
            default_hosts.add(_strip_host_port(h))
        self._allowed_hosts = frozenset(default_hosts)

        handler_cls = self._make_handler_class()
        server_cls = _IPv6ThreadingHTTPServer if ":" in cleaned_bind else ThreadingHTTPServer
        self._httpd = server_cls((cleaned_bind, int(port)), handler_cls)
        self.port = int(self._httpd.server_address[1])
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host = f"[{self.bind}]" if ":" in self.bind else self.bind
        return f"http://{host}:{self.port}"

    def start_background(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def __enter__(self) -> BridgeServer:
        self.start_background()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _make_handler_class(self) -> type[BaseHTTPRequestHandler]:
        bridge = self

        class BridgeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                # Silence default stderr access logs (avoid leaking metadata/tokens).
                return

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _check_host(self) -> bool:
                host_hdr = self.headers.get("Host", "")
                if not host_hdr:
                    self._send_json(403, {"error": "missing_host_header"})
                    return False
                host_only = _strip_host_port(host_hdr)
                if host_only not in bridge._allowed_hosts:
                    if not (
                        bridge._allow_remote_bind
                        and bridge.bind in ("0.0.0.0", "::")
                        and host_only == bridge.bind
                    ):
                        self._send_json(403, {"error": "invalid_host_header"})
                        return False
                return True

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                provided = auth[7:].strip()
                if not hmac.compare_digest(provided, bridge.token):
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                return True

            def _read_json_body(self) -> dict[str, Any] | None:
                ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    self._send_json(415, {"error": "content_type_must_be_application_json"})
                    return None
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(400, {"error": "missing_content_length"})
                    return None
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return None
                if length < 0 or length > MAX_BODY_BYTES:
                    self._send_json(413, {"error": "payload_too_large"})
                    return None
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "invalid_json"})
                    return None
                if not isinstance(data, dict):
                    self._send_json(400, {"error": "json_body_must_be_object"})
                    return None
                return data

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_host():
                    return
                parsed = urlsplit(self.path)
                if parsed.path == "/health":
                    self._send_json(200, {"status": "ok", "schema_version": SCHEMA_VERSION})
                    return

                if not self._check_auth():
                    return

                if parsed.path == "/pending":
                    qs = parse_qs(parsed.query)
                    raw_limit = qs.get("limit", ["50"])[0]
                    try:
                        limit = int(raw_limit)
                    except ValueError:
                        self._send_json(400, {"error": "invalid_limit"})
                        return
                    rows = bridge.graph.lease_handoffs(
                        limit=limit,
                        lease_seconds=bridge.lease_seconds,
                    )
                    items = []
                    for row in rows:
                        scheme, origin_scope = _compute_origin_scope(row["url"], row["vhost"])
                        items.append(
                            {
                                "id": row["id"],
                                "port_id": row["port_id"],
                                "url": row["url"],
                                "vhost": row["vhost"],
                                "scheme": scheme,
                                "origin_scope": origin_scope,
                            }
                        )
                    self._send_json(
                        200,
                        {"lease_seconds": bridge.lease_seconds, "items": items},
                    )
                    return

                if parsed.path == "/provenance":
                    qs = parse_qs(parsed.query)
                    raw_eid = qs.get("endpoint_id", [None])[0]
                    if raw_eid is None:
                        self._send_json(200, {"items": list_provenance(bridge.graph)})
                        return
                    try:
                        eid = int(raw_eid)
                    except ValueError:
                        self._send_json(400, {"error": "invalid_endpoint_id"})
                        return
                    entry = get_endpoint_provenance(bridge.graph, eid)
                    if entry is None:
                        self._send_json(404, {"error": "endpoint_not_found"})
                        return
                    self._send_json(200, {"chain": entry})
                    return

                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_host():
                    return
                if not self._check_auth():
                    return
                body = self._read_json_body()
                if body is None:
                    return

                parsed = urlsplit(self.path)

                if parsed.path == "/ack":
                    ids = body.get("ids")
                    if not isinstance(ids, list) or not all(
                        isinstance(i, int) and not isinstance(i, bool) for i in ids
                    ):
                        self._send_json(400, {"error": "ids_must_be_int_list"})
                        return
                    acked = bridge.graph.ack_handoffs(ids)
                    self._send_json(200, {"acked": acked})
                    return

                if parsed.path == "/fail":
                    raw_items = body.get("items")
                    if not isinstance(raw_items, list):
                        self._send_json(400, {"error": "items_must_be_list"})
                        return
                    pairs: list[tuple[int, str]] = []
                    for item in raw_items:
                        if (
                            not isinstance(item, dict)
                            or not isinstance(item.get("id"), int)
                            or isinstance(item.get("id"), bool)
                        ):
                            self._send_json(400, {"error": "invalid_fail_item"})
                            return
                        pairs.append((item["id"], str(item.get("reason", "unknown"))))
                    failed = bridge.graph.fail_handoffs(pairs)
                    self._send_json(200, {"failed": failed})
                    return

                if parsed.path == "/observe":
                    raw_host = body.get("host")
                    raw_ports = body.get("ports")
                    source = str(body.get("source", "burp"))
                    via_url = body.get("via_url")
                    if not isinstance(raw_host, str) or not isinstance(raw_ports, list):
                        self._send_json(400, {"error": "host_and_ports_required"})
                        return
                    try:
                        host = validate_nmap_target(raw_host)
                        ports = validate_port_list(raw_ports)
                    except ScopeError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return

                    decision = bridge.scope.check_target(host, resolver=bridge.resolver)
                    bridge.graph.record_scope_check(decision, action="reverse_sync")
                    if not decision.allowed:
                        bridge.graph.record_change(
                            f"out_of_scope_seen:reverse_sync:{host}",
                            "out_of_scope_seen",
                            host,
                            detail={
                                "action": "reverse_sync",
                                "source": source,
                                "via_url": str(via_url) if via_url else None,
                                "reason": decision.reason,
                            },
                        )
                        self._send_json(202, {"action": "out_of_scope"})
                        return

                    key = (host, tuple(sorted(ports)))
                    with bridge._observed_lock:
                        if key in bridge._observed_keys:
                            self._send_json(202, {"action": "deduped"})
                            return
                        bridge._observed_keys.add(key)

                    if bridge.on_observe is not None:
                        bridge.on_observe(host, ports, source, str(via_url) if via_url else None)
                    self._send_json(202, {"action": "enqueued"})
                    return

                if parsed.path == "/events":
                    kind = body.get("kind")
                    subject = body.get("subject")
                    detail = body.get("detail")
                    if kind not in _VALID_CHANGE_KINDS or not isinstance(subject, str) or not subject:
                        self._send_json(400, {"error": "invalid_event_payload"})
                        return
                    detail_dict = {"detail": detail} if isinstance(detail, str) else (
                        detail if isinstance(detail, dict) else None
                    )
                    dedup = f"burp_event:{kind}:{subject}:{detail if isinstance(detail, str) else ''}"
                    bridge.graph.record_change(dedup, kind, subject, detail=detail_dict)
                    self._send_json(201, {"recorded": True})
                    return

                self._send_json(404, {"error": "not_found"})

        return BridgeHandler
