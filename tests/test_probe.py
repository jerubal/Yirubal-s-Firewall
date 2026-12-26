"""Tests for TrafficGovernor, active fingerprinting, and vhost replay (FR-10, FR-12, FR-18)."""

from __future__ import annotations

import socket
import sys
import threading
import unittest
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.graph import AssetGraph
from netstitch.probe import (
    TrafficGovernor,
    compute_dynamic_line_mask,
    fingerprint_port,
    is_material_difference,
    normalize_response,
    replay_vhosts_for_port,
)
from netstitch.probe.vhost import RawHttpResponse
from netstitch.scope import ScopeAllowlist


class _LoopbackMockServer:
    """Minimal threaded TCP server on 127.0.0.1:0 for deterministic probe tests."""

    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(1.0)
            try:
                self._handler(conn)
            except OSError:
                pass

    def __enter__(self) -> _LoopbackMockServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


def _get_unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestTrafficGovernor(unittest.TestCase):
    def test_per_ip_pacing_and_global_concurrency(self) -> None:
        fake_time = [10.0]
        sleeps: list[float] = []

        def fake_clock() -> float:
            return fake_time[0]

        def fake_sleep(dur: float) -> None:
            sleeps.append(round(dur, 4))
            fake_time[0] += dur

        gov = TrafficGovernor(
            max_concurrency=2,
            per_host_delay_ms=100,
            jitter_ms=0,
            clock=fake_clock,
            sleeper=fake_sleep,
        )
        with gov.acquire("127.0.0.1"):
            pass
        with gov.acquire("127.0.0.1"):
            pass
        with gov.acquire("127.0.0.2"):
            pass

        self.assertEqual(sleeps, [0.1])  # second call to same IP waited 100ms; different IP waited 0
        self.assertEqual(gov.total_permits, 3)
        self.assertLessEqual(gov.peak_concurrency, 2)

        with self.assertRaises(ValueError):
            TrafficGovernor(max_concurrency=0)
        with self.assertRaises(ValueError):
            TrafficGovernor(per_host_delay_ms=-1)


class TestActiveFingerprinting(unittest.TestCase):
    def test_scope_denial_sends_zero_traffic(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24"])
        with AssetGraph(":memory:") as graph:
            res = fingerprint_port("127.0.0.1", 80, scope=scope, graph=graph)
            self.assertTrue(res.denied_by_scope)
            self.assertEqual(res.verified, "unknown")
            self.assertEqual(graph.row_counts()["scope_check"], 1)
            self.assertEqual(graph.row_counts()["change"], 1)

    def test_plaintext_http_options_and_fallback(self) -> None:
        def http_handler(conn: socket.socket) -> None:
            data = conn.recv(1024)
            if data.startswith(b"OPTIONS *"):
                conn.sendall(b"HTTP/1.1 200 OK\r\nAllow: GET,HEAD,OPTIONS\r\nContent-Length: 0\r\n\r\n")

        def drop_options_handler(conn: socket.socket) -> None:
            data = conn.recv(1024)
            if data.startswith(b"OPTIONS *"):
                return  # drop connection
            if data.startswith(b"HEAD /"):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        scope = ScopeAllowlist(["127.0.0.1"])
        gov = TrafficGovernor(max_concurrency=4, per_host_delay_ms=0)

        with _LoopbackMockServer(http_handler) as srv:
            res = fingerprint_port("127.0.0.1", srv.port, scope=scope, governor=gov, timeout=1.0)
            self.assertEqual(res.verified, "http")
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.method_used, "options_*")

        with _LoopbackMockServer(drop_options_handler) as srv:
            res = fingerprint_port("127.0.0.1", srv.port, scope=scope, governor=gov, timeout=1.0)
            self.assertEqual(res.verified, "http")
            self.assertEqual(res.method_used, "head_/")

    def test_h2c_websocket_plain_tcp_and_refused(self) -> None:
        def h2c_handler(conn: socket.socket) -> None:
            data = conn.recv(1024)
            if data.startswith(b"PRI * HTTP/2.0"):
                # Empty SETTINGS frame: len=0, type=0x04, flags=0x00, stream_id=0
                conn.sendall(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")

        def ws_handler(conn: socket.socket) -> None:
            data = conn.recv(2048)
            if b"Upgrade: websocket" in data:
                conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n")

        def echo_handler(conn: socket.socket) -> None:
            data = conn.recv(1024)
            if data:
                conn.sendall(b"ECHO:" + data[:32])

        scope = ScopeAllowlist(["127.0.0.1"])
        gov = TrafficGovernor(max_concurrency=4, per_host_delay_ms=0)

        with _LoopbackMockServer(h2c_handler) as srv:
            res = fingerprint_port("127.0.0.1", srv.port, scope=scope, governor=gov, timeout=1.0)
            self.assertEqual(res.verified, "h2c")

        with _LoopbackMockServer(ws_handler) as srv:
            res_ws = fingerprint_port("127.0.0.1", srv.port, scope=scope, governor=gov, probe_ws=True, timeout=1.0)
            self.assertEqual(res_ws.verified, "ws")
            self.assertEqual(res_ws.status_code, 101)

        with _LoopbackMockServer(echo_handler) as srv:
            res_tcp = fingerprint_port("127.0.0.1", srv.port, scope=scope, governor=gov, timeout=1.0)
            self.assertEqual(res_tcp.verified, "non-http")

        closed_port = _get_unused_port()
        res_refused = fingerprint_port("127.0.0.1", closed_port, scope=scope, governor=gov, timeout=0.5)
        self.assertEqual(res_refused.verified, "unknown")
        self.assertIsNotNone(res_refused.connection_error)


class TestVhostReplay(unittest.TestCase):
    def test_noise_normalization_and_same_length_diff(self) -> None:
        a = RawHttpResponse(
            200,
            {"Date": "Sat, 26 Dec 2026 00:00:01 GMT", "X-Request-Id": "aaaa1111bbbb2222"},
            "<h1>Welcome</h1>\nreq=550e8400-e29b-41d4-a716-446655440000\nnonce_a",
        )
        b = RawHttpResponse(
            200,
            {"Date": "Sat, 26 Dec 2026 00:00:02 GMT", "X-Request-Id": "cccc3333dddd4444"},
            "<h1>Welcome</h1>\nreq=660e8400-e29b-41d4-a716-446655440099\nnonce_b",
        )
        mask = compute_dynamic_line_mask(a.body, b.body)
        na = normalize_response(a, dynamic_lines=mask)
        nb = normalize_response(b, dynamic_lines=mask)
        self.assertFalse(is_material_difference(na, nb))

        # Same length, different app content -> material difference detected!
        c = RawHttpResponse(200, {}, "<h1>App Alpha</h1>")
        d = RawHttpResponse(200, {}, "<h1>App Bravo</h1>")
        self.assertTrue(is_material_difference(normalize_response(c), normalize_response(d)))

    def test_replay_discovers_vhosts_skips_wildcards_and_respects_scope(self) -> None:
        responses = {
            "": [
                RawHttpResponse(200, {"Date": "t1"}, "Default site\nreq=11111111-1111-1111-1111-111111111111"),
                RawHttpResponse(200, {"Date": "t2"}, "Default site\nreq=22222222-2222-2222-2222-222222222222"),
            ],
            "same.example.com": [
                RawHttpResponse(200, {"Date": "t3"}, "Default site\nreq=33333333-3333-3333-3333-333333333333"),
            ],
            "app1.example.com": [
                RawHttpResponse(200, {"Date": "t4"}, "Admin Console v2"),
            ],
            "external.other.com": [
                RawHttpResponse(200, {"Date": "t5"}, "Other Tenant App"),
            ],
        }

        def fake_fetch(_ip: str, _port: int, vhost: str, _tls: bool) -> RawHttpResponse | None:
            queue = responses.get(vhost)
            return queue.pop(0) if queue else None

        scope = ScopeAllowlist(["10.0.0.0/24", "*.example.com"], resolver=lambda _h: ["10.0.0.10"])
        gov = TrafficGovernor(max_concurrency=4, per_host_delay_ms=0)

        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.10")
            pid = graph.upsert_port(hid, "tcp", 8443, "open", guess="https", verified="https")
            graph.upsert_vhost(pid, "", source="default")
            graph.upsert_vhost(pid, "same.example.com", source="san")
            graph.upsert_vhost(pid, "app1.example.com", source="san")
            graph.upsert_vhost(pid, "*.dev.example.com", source="san", is_wildcard=True)
            graph.upsert_vhost(pid, "external.other.com", source="san")

            res = replay_vhosts_for_port(
                graph,
                pid,
                scope=scope,
                governor=gov,
                fetcher=fake_fetch,
                allow_host_header_on_scoped_ip=False,
            )
            self.assertEqual(res.discovered_vhosts, ("app1.example.com",))
            self.assertEqual(res.skipped_wildcard, 1)
            self.assertEqual(res.skipped_scope, 1)
            self.assertEqual(graph.row_counts()["endpoint"], 1)
            self.assertEqual(graph.row_counts()["handoff"], 1)

    def test_default_vhost_fetch_over_loopback_http(self) -> None:
        def vhost_http_handler(conn: socket.socket) -> None:
            raw = conn.recv(2048)
            if b"Host: admin.lab.local" in raw:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Date: Sat, 26 Dec 2026 00:00:00 GMT\r\n\r\nADMIN PANEL"
                )
            else:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Date: Sat, 26 Dec 2026 00:00:00 GMT\r\n\r\nDEFAULT SITE"
                )

        scope = ScopeAllowlist(["127.0.0.1", "admin.lab.local"], resolver=lambda _h: ["127.0.0.1"])
        gov = TrafficGovernor(max_concurrency=4, per_host_delay_ms=0)
        with _LoopbackMockServer(vhost_http_handler) as srv:
            with AssetGraph(":memory:") as graph:
                hid = graph.upsert_host("127.0.0.1")
                pid = graph.upsert_port(hid, "tcp", srv.port, "open", guess="http", verified="http")
                graph.upsert_vhost(pid, "", source="default")
                graph.upsert_vhost(pid, "admin.lab.local", source="san")
                res = replay_vhosts_for_port(graph, pid, scope=scope, governor=gov)
                self.assertEqual(res.discovered_vhosts, ("admin.lab.local",))
                self.assertEqual(res.tested, 1)

    def test_allow_host_header_on_scoped_ip_mode(self) -> None:
        def fake_fetch(_ip: str, _port: int, vhost: str, _tls: bool) -> RawHttpResponse | None:
            if vhost == "shared.other.com":
                return RawHttpResponse(200, {}, "Shared Tenant")
            return RawHttpResponse(200, {}, "Default")

        scope = ScopeAllowlist(["10.0.0.0/24"])
        gov = TrafficGovernor(max_concurrency=2, per_host_delay_ms=0)
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.10")
            pid = graph.upsert_port(hid, "tcp", 80, "open", guess="http", verified="http")
            graph.upsert_vhost(pid, "", source="default")
            graph.upsert_vhost(pid, "shared.other.com", source="san")
            res = replay_vhosts_for_port(
                graph,
                pid,
                scope=scope,
                governor=gov,
                fetcher=fake_fetch,
                allow_host_header_on_scoped_ip=True,
            )
            self.assertEqual(res.discovered_vhosts, ("shared.other.com",))


if __name__ == "__main__":
    unittest.main()
