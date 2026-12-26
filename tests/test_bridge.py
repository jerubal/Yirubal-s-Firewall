"""Integration tests for the authenticated localhost bridge server (FR-8, §5.2)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.bridge import BridgeServer, is_loopback_host
from netstitch.graph import AssetGraph
from netstitch.nmap import parse_nmap_xml
from netstitch.scope import ScopeAllowlist


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, object] | bytes | None = None,
) -> tuple[int, dict[str, object]]:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestBridgeServer(unittest.TestCase):
    def test_refuses_non_loopback_bind_without_override(self) -> None:
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("192.168.1.5"))

        with AssetGraph(":memory:") as graph:
            scope = ScopeAllowlist(["10.0.0.0/24"])
            with self.assertRaises(ValueError):
                BridgeServer(graph, scope, bind="0.0.0.0", port=0)

    def test_auth_csrf_host_header_and_full_handoff_lifecycle(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
        observed: list[tuple[str, tuple[int, ...], str, str | None]] = []

        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / "bridge.token"
            with AssetGraph(":memory:") as graph:
                sid = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
                graph.ingest_parsed_scan(sid, parsed)
                scope = ScopeAllowlist(["10.0.0.0/24"], resolver=lambda _h: ["10.0.0.99"])

                with BridgeServer(
                    graph,
                    scope,
                    bind="127.0.0.1",
                    port=0,
                    lease_seconds=60,
                    token_file=token_path,
                    on_observe=lambda h, p, s, v: observed.append((h, p, s, v)),
                ) as bridge:
                    self.assertTrue(token_path.exists())
                    self.assertEqual(token_path.read_text(encoding="utf-8").strip(), bridge.token)
                    auth = {"Authorization": f"Bearer {bridge.token}"}

                    # /health requires no auth.
                    st, payload = _http_req(f"{bridge.url}/health")
                    self.assertEqual(st, 200)
                    self.assertEqual(payload["status"], "ok")

                    # Missing/wrong auth -> 401.
                    st, _ = _http_req(f"{bridge.url}/pending")
                    self.assertEqual(st, 401)
                    st, _ = _http_req(f"{bridge.url}/pending", headers={"Authorization": "Bearer wrong"})
                    self.assertEqual(st, 401)

                    # Evil Host header (DNS rebinding) -> 403.
                    st, _ = _http_req(f"{bridge.url}/health", headers={"Host": "evil.example"})
                    self.assertEqual(st, 403)

                    # Wrong Content-Type on POST -> 415.
                    st, _ = _http_req(
                        f"{bridge.url}/ack",
                        method="POST",
                        headers={**auth, "Content-Type": "text/plain"},
                        body=b'{"ids":[]}',
                    )
                    self.assertEqual(st, 415)

                    # Sequential GET /pending returns disjoint sets.
                    st1, p1 = _http_req(f"{bridge.url}/pending?limit=2", headers=auth)
                    st2, p2 = _http_req(f"{bridge.url}/pending?limit=2", headers=auth)
                    self.assertEqual(st1, 200)
                    self.assertEqual(st2, 200)
                    ids1 = [item["id"] for item in p1["items"]]  # type: ignore[index]
                    ids2 = [item["id"] for item in p2["items"]]  # type: ignore[index]
                    self.assertEqual(len(ids1), 2)
                    self.assertEqual(len(ids2), 2)
                    self.assertTrue(set(ids1).isdisjoint(set(ids2)))

                    # POST /ack and POST /fail.
                    st_ack, ack_res = _http_req(
                        f"{bridge.url}/ack",
                        method="POST",
                        headers=auth,
                        body={"ids": ids1},
                    )
                    self.assertEqual(st_ack, 200)
                    self.assertEqual(ack_res["acked"], 2)

                    st_fail, fail_res = _http_req(
                        f"{bridge.url}/fail",
                        method="POST",
                        headers=auth,
                        body={"items": [{"id": ids2[0], "reason": "connection_reset"}]},
                    )
                    self.assertEqual(st_fail, 200)
                    self.assertEqual(fail_res["failed"], 1)

                    # POST /observe: in-scope enqueued, duplicate deduped, bad target 400.
                    st_obs1, obs1 = _http_req(
                        f"{bridge.url}/observe",
                        method="POST",
                        headers=auth,
                        body={"host": "app2.lab.local", "ports": [8443], "source": "redirect"},
                    )
                    st_obs2, obs2 = _http_req(
                        f"{bridge.url}/observe",
                        method="POST",
                        headers=auth,
                        body={"host": "app2.lab.local", "ports": [8443], "source": "redirect"},
                    )
                    st_obs_bad, _ = _http_req(
                        f"{bridge.url}/observe",
                        method="POST",
                        headers=auth,
                        body={"host": "-iL", "ports": [80]},
                    )
                    self.assertEqual((st_obs1, obs1["action"]), (202, "enqueued"))
                    self.assertEqual((st_obs2, obs2["action"]), (202, "deduped"))
                    self.assertEqual(st_obs_bad, 400)
                    self.assertEqual(len(observed), 1)

                    # POST /observe out-of-scope records out_of_scope_seen without callback.
                    bridge.resolver = lambda _h: ["93.184.216.34"]
                    st_oos, oos = _http_req(
                        f"{bridge.url}/observe",
                        method="POST",
                        headers=auth,
                        body={"host": "evil.example", "ports": [443], "source": "redirect"},
                    )
                    self.assertEqual((st_oos, oos["action"]), (202, "out_of_scope"))
                    self.assertEqual(len(observed), 1)

                    # POST /events records Burp event cleanly.
                    st_ev, ev_res = _http_req(
                        f"{bridge.url}/events",
                        method="POST",
                        headers=auth,
                        body={"kind": "out_of_scope_seen", "subject": "https://other.example/", "detail": "302"},
                    )
                    self.assertEqual((st_ev, ev_res["recorded"]), (201, True))

                    # Unknown endpoint -> 404.
                    st_404, _ = _http_req(f"{bridge.url}/nope", headers=auth)
                    self.assertEqual(st_404, 404)


if __name__ == "__main__":
    unittest.main()
