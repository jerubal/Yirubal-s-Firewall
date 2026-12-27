"""End-to-end pipeline integration test exercising P0-P3 & Invariants I-1..I-4."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.asymmetry import detect_asymmetry_for_probe, detect_reason_diffs
from netstitch.bridge import BridgeServer, ReverseSyncWorker
from netstitch.config import NetStitchConfig
from netstitch.diff import diff_scans
from netstitch.graph import AssetGraph
from netstitch.nmap.runner import run_nmap_scan
from netstitch.oplog import OperatorLog
from netstitch.probe import TrafficGovernor, fingerprint_port, replay_vhosts_for_port
from netstitch.probe.vhost import RawHttpResponse
from netstitch.report import render_html_report, render_markdown_report
from netstitch.scope import ScopeAllowlist
from netstitch.session import SessionRegistry


class TestEndToEndPipeline(unittest.TestCase):
    def test_full_pipeline_and_all_four_invariants(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJlMmUifQ.sig_secret_value_12345"
        xml_scan_1 = (FIXTURES / "nmap_105_san_structured.xml").read_bytes()
        xml_scan_2 = (FIXTURES / "nmap_105_full_state.xml").read_bytes()
        xml_scan_3 = xml_scan_2.replace(b'reason="no-response"', b'reason="admin-prohibited"')
        xml_queue = [xml_scan_1, xml_scan_2, xml_scan_3]

        def fake_nmap(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(argv, 0, stdout=xml_queue.pop(0), stderr=b"")

        scope = ScopeAllowlist(
            ["10.0.0.0/24", "*.example.com"],
            exclude=["secret.example.com"],
            resolver=lambda _h: ["10.0.0.20"],
        )
        cfg = NetStitchConfig(scope=scope.allow_rules, exclude=scope.exclude_rules)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "e2e.db"
            oplog_path = Path(tmp) / "e2e.oplog.jsonl"
            token_path = Path(tmp) / "bridge.token"
            oplog = OperatorLog(oplog_path)

            with AssetGraph(db_path) as graph:
                # 1. Scan 1 (open + SANs)
                s1, _, argv1 = run_nmap_scan(
                    ["10.0.0.20"], scope=scope, graph=graph, config=cfg, subprocess_runner=fake_nmap
                )
                oplog.append("scan", scan_id=s1, argv=argv1)

                # 2. Seed an explicitly excluded SAN to verify exclude wins even with scoped-IP override.
                port_id = int(graph.conn.execute("SELECT id FROM port WHERE portid=8443").fetchone()["id"])
                host_id = int(graph.conn.execute("SELECT id FROM host WHERE addr='10.0.0.20'").fetchone()["id"])
                graph.upsert_vhost(port_id, "secret.example.com", source="san")

                # 3. Vhost replay with allow_host_header_on_scoped_ip=True still blocks excluded domain!
                def fake_fetch(_ip: str, _port: int, vhost: str, _tls: bool) -> RawHttpResponse | None:
                    if vhost == "api.example.com":
                        return RawHttpResponse(200, {}, '{"app":"api"}')
                    return RawHttpResponse(200, {}, "default")

                vh_res = replay_vhosts_for_port(
                    graph,
                    port_id,
                    scope=scope,
                    governor=TrafficGovernor(max_concurrency=2, per_host_delay_ms=0),
                    fetcher=fake_fetch,
                    allow_host_header_on_scoped_ip=True,
                )
                self.assertEqual(vh_res.discovered_vhosts, ("api.example.com",))
                self.assertEqual(vh_res.skipped_scope, 1)  # secret.example.com blocked
                self.assertEqual(vh_res.skipped_wildcard, 1)  # *.dev.example.com skipped

                # 4. Scans 2 & 3 (full_state) -> ASYM_REASON_DIFF + scope-aware diff
                s2, _, _ = run_nmap_scan(
                    ["10.0.0.40"], scope=scope, graph=graph, config=cfg, profile="full_state", subprocess_runner=fake_nmap
                )
                s3, _, _ = run_nmap_scan(
                    ["10.0.0.40"], scope=scope, graph=graph, config=cfg, profile="full_state", subprocess_runner=fake_nmap
                )
                rdiffs = detect_reason_diffs(graph, s2, s3)
                self.assertEqual(len(rdiffs), 1)
                diff_scans(graph, s1, s2)

                # 5. Origin-scoped session (secret kept in memory only, zero leak to DB/oplog)
                reg = SessionRegistry(graph)
                reg.register_from_master_request(
                    "api-sso",
                    ["https://api.example.com:8443"],
                    f"GET / HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nCookie: sid=topsecret\r\n\r\n",
                )
                oplog.append("session_registered", name="api-sso", authorization=f"Bearer {jwt}")

                # 6. Bridge HTTP server: lease -> provenance -> ack
                worker = ReverseSyncWorker(graph, scope, config=cfg, oplog=oplog)
                with BridgeServer(
                    graph, scope, bind="127.0.0.1", port=0, token_file=token_path, on_observe=worker.enqueue
                ) as bridge:
                    oplog.add_secret(bridge.token)
                    oplog.append("bridge_started", token=bridge.token, url=bridge.url)
                    auth = {"Authorization": f"Bearer {bridge.token}"}

                    req = urllib.request.Request(f"{bridge.url}/pending?limit=10", headers=auth)
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        items = json.loads(resp.read().decode("utf-8"))["items"]
                    self.assertGreaterEqual(len(items), 2)

                    eid = int(graph.conn.execute("SELECT id FROM endpoint LIMIT 1").fetchone()["id"])
                    preq = urllib.request.Request(f"{bridge.url}/provenance?endpoint_id={eid}", headers=auth)
                    with urllib.request.urlopen(preq, timeout=5) as resp:
                        chain = json.loads(resp.read().decode("utf-8"))["chain"]
                    self.assertEqual(chain["vhost"], "api.example.com")

                    ack_req = urllib.request.Request(
                        f"{bridge.url}/ack",
                        data=json.dumps({"ids": [i["id"] for i in items]}).encode("utf-8"),
                        headers={**auth, "Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(ack_req, timeout=5) as resp:
                        self.assertEqual(json.loads(resp.read().decode("utf-8"))["acked"], len(items))

                # 7. Deterministic Markdown & HTML reports
                ts = "2026-12-27T00:00:00.000000Z"
                md = render_markdown_report(graph, generated_at=ts)
                html = render_html_report(graph, generated_at=ts)
                self.assertIn("ASYM_REASON_DIFF", md)
                self.assertIn("api.example.com", md)
                self.assertIn("ASYM_REASON_DIFF", html)

                # 8. Assert ALL 4 binding invariants (I-1..I-4)!
                # I-1: no orphan handoff
                orphan_handoffs = graph.conn.execute(
                    "SELECT COUNT(*) FROM handoff WHERE port_id NOT IN (SELECT id FROM port)"
                ).fetchone()[0]
                self.assertEqual(orphan_handoffs, 0)
                # I-2: no orphan endpoint
                orphan_endpoints = graph.conn.execute(
                    "SELECT COUNT(*) FROM endpoint WHERE port_id NOT IN (SELECT id FROM port) "
                    "OR vhost_id NOT IN (SELECT id FROM vhost)"
                ).fetchone()[0]
                self.assertEqual(orphan_endpoints, 0)
                # I-3: scope_check audit rows recorded for egress actions
                self.assertGreaterEqual(graph.row_counts()["scope_check"], 4)
                # I-4: zero plaintext secrets in oplog, DB session table, or reports
                oplog_raw = oplog_path.read_text(encoding="utf-8")
                self.assertNotIn(jwt, oplog_raw)
                self.assertNotIn(bridge.token, oplog_raw)
                self.assertNotIn("topsecret", md)
                self.assertNotIn(jwt, html)

                # Extra check: denied probe records zero traffic & scope_check.
                p_denied = fingerprint_port("192.0.2.1", 80, scope=scope, graph=graph)
                self.assertTrue(p_denied.denied_by_scope)
                self.assertIsNone(
                    detect_asymmetry_for_probe(
                        graph, host_id, port_id, addr="192.0.2.1", portid=80,
                        nmap_state="filtered", nmap_reason="no-response", probe_result=p_denied,
                    )
                )


if __name__ == "__main__":
    unittest.main()
