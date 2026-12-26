"""Tests for Phase 3: origin-scoped sessions, provenance, watch mode, and HTML report."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.bridge import BridgeServer
from netstitch.cli import main as cli_main
from netstitch.graph import AssetGraph
from netstitch.nmap import parse_nmap_xml
from netstitch.provenance import get_endpoint_provenance, list_provenance
from netstitch.report import render_html_report, write_html_report
from netstitch.scope import ScopeAllowlist
from netstitch.session import (
    SessionRegistry,
    SessionScopeError,
    extract_auth_headers_from_raw_request,
    should_replay_auth,
)
from netstitch.watch import InstanceLock, LockfileError, WatchRunner, prune_retention


def _get_json(url: str, headers: dict[str, str]) -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestSessionRegistry(unittest.TestCase):
    def test_master_request_extraction_and_origin_scoping(self) -> None:
        raw = (
            "GET /api/me HTTP/1.1\r\n"
            "Host: app1.example.com:8443\r\n"
            "Cookie: sso=secret-cookie-value\r\n"
            "Authorization: Bearer jwt-secret-value\r\n"
            "User-Agent: Burp\r\n"
            "X-Custom-Auth: custom-val\r\n\r\n"
        )
        extracted = extract_auth_headers_from_raw_request(raw, extra_header_names=["X-Custom-Auth"])
        self.assertEqual(
            extracted,
            {
                "Cookie": "sso=secret-cookie-value",
                "Authorization": "Bearer jwt-secret-value",
                "X-Custom-Auth": "custom-val",
            },
        )

        with AssetGraph(":memory:") as graph:
            reg = SessionRegistry(graph)
            # Empty origin_scope must fail closed.
            with self.assertRaises(SessionScopeError):
                reg.register("bad", [], {"Cookie": "a=b"})

            profile = reg.register_from_master_request(
                "sso-group-a",
                ["https://app1.example.com:8443", "https://app2.example.com:9443", "*.sso.example.com"],
                raw,
                extra_header_names=["X-Custom-Auth"],
            )
            # repr must never leak secret values.
            self.assertNotIn("secret-cookie-value", repr(profile))
            self.assertNotIn("jwt-secret-value", repr(profile))

            # SQLite session table stores metadata only — zero plaintext secrets!
            row = graph.conn.execute("SELECT scope_json, header_names_json FROM session WHERE name='sso-group-a'").fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn("secret-cookie-value", str(dict(row)))
            self.assertNotIn("jwt-secret-value", str(dict(row)))

            # Triggers on 302 login redirect & 401 within declared scope.
            self.assertIs(
                reg.select_for_response("https://app2.example.com:9443/dash", 302, location_header="/login?next=/dash"),
                profile,
            )
            self.assertIs(
                reg.select_for_response("https://portal.sso.example.com/api", 401),
                profile,
            )
            # Does NOT trigger on non-login 302 or 200.
            self.assertIsNone(
                reg.select_for_response("https://app2.example.com:9443/", 302, location_header="/docs")
            )
            self.assertFalse(should_replay_auth(200))
            # NEVER replays to unrelated port/origin outside session scope!
            self.assertIsNone(
                reg.select_for_response("https://app2.example.com:8080/api", 401)
            )
            self.assertIsNone(
                reg.select_for_response("https://unrelated.other.com/", 302, location_header="/login")
            )

            # Expired profile is never selected.
            expired_ts = "2020-01-01T00:00:00.000000Z"
            reg.register("old", ["https://legacy.example.com"], {"Cookie": "x=1"}, expires_at=expired_ts)
            self.assertIsNone(
                reg.select_for_response("https://legacy.example.com/api", 401)
            )


class TestProvenanceAndBridgeEndpoint(unittest.TestCase):
    def test_provenance_resolution_and_bridge_api(self) -> None:
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.10")
            pid = graph.upsert_port(hid, "tcp", 8443, "open", service_name="http", tunnel="ssl", product="nginx", version="1.24.0")
            vid = graph.upsert_vhost(pid, "api.example.com", source="san")
            eid = graph.upsert_endpoint(pid, vid, "GET", "/v1/health", status_code=200, digest="abc123")

            entry = get_endpoint_provenance(graph, eid)
            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertEqual(entry["product"], "nginx")
            self.assertEqual(entry["version"], "1.24.0")
            self.assertIn("api.example.com", entry["chain_str"])
            self.assertEqual(len(list_provenance(graph)), 1)
            self.assertIsNone(get_endpoint_provenance(graph, 99999))

            scope = ScopeAllowlist(["10.0.0.0/24"])
            with BridgeServer(graph, scope, bind="127.0.0.1", port=0) as bridge:
                auth = {"Authorization": f"Bearer {bridge.token}"}
                st_all, body_all = _get_json(f"{bridge.url}/provenance", auth)
                self.assertEqual(st_all, 200)
                self.assertEqual(len(body_all["items"]), 1)  # type: ignore[arg-type]

                st_one, body_one = _get_json(f"{bridge.url}/provenance?endpoint_id={eid}", auth)
                self.assertEqual(st_one, 200)
                self.assertEqual(body_one["chain"]["endpoint_id"], eid)  # type: ignore[index]

                st_bad, _ = _get_json(f"{bridge.url}/provenance?endpoint_id=nope", auth)
                self.assertEqual(st_bad, 400)
                st_miss, _ = _get_json(f"{bridge.url}/provenance?endpoint_id=9999", auth)
                self.assertEqual(st_miss, 404)


class TestWatchAndHtmlReport(unittest.TestCase):
    def test_instance_lock_live_collision_and_stale_reclaim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "eng.lock"
            with InstanceLock(lock_path):
                # Same live PID collides cleanly.
                with self.assertRaises(LockfileError):
                    InstanceLock(lock_path).acquire()
            self.assertFalse(lock_path.exists())

            # Stale lock from non-existent PID is reclaimed.
            lock_path.write_text("99999999\n", encoding="utf-8")
            with InstanceLock(lock_path):
                self.assertEqual(int(lock_path.read_text(encoding="utf-8").strip()), os.getpid())

    def test_watch_runner_multi_cycle_and_retention_pruning(self) -> None:
        xml_v1 = (FIXTURES / "nmap_104_basic.xml").read_bytes()
        xml_v2 = xml_v1.replace(
            b'<port protocol="tcp" portid="10250">',
            b'<port protocol="tcp" portid="8888"><state state="open" reason="syn-ack"/><service name="http"/></port>'
            b'<port protocol="tcp" portid="10250">',
        )
        payloads = [xml_v1, xml_v2]

        def fake_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(argv, 0, stdout=payloads.pop(0), stderr=b"")

        scope = ScopeAllowlist(["10.0.0.0/24"])
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "watch.lock"
            with AssetGraph(":memory:") as graph:
                # Seed an old scan + scope check to test retention pruning.
                old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="microseconds").replace("+00:00", "Z")
                old_sid = graph.create_scan(profile="standard", port_spec="80", scope=["10.0.0.0/24"], started_at=old_ts)
                graph.conn.execute(
                    "INSERT INTO scope_check (action, target, resolved_ip, allowed, rule_matched, checked_at) VALUES ('nmap', '10.0.0.1', '10.0.0.1', 1, 'allow', ?)",
                    (old_ts,),
                )
                watcher = WatchRunner(
                    graph,
                    scope,
                    ["10.0.0.10"],
                    lock_path=lock,
                    interval_seconds=1,
                    retention_days=14,
                    subprocess_runner=fake_runner,
                )
                summaries = watcher.run(max_cycles=2)
                self.assertEqual(len(summaries), 2)
                self.assertEqual(summaries[1]["changes_emitted"], 1)  # exactly one new_port (8888)
                self.assertIsNone(
                    graph.conn.execute("SELECT id FROM scan WHERE id=?", (old_sid,)).fetchone()
                )
                self.assertEqual(prune_retention(graph, retention_days=14)["deleted_scans"], 0)

    def test_html_report_determinism_and_xss_escaping(self) -> None:
        ts = "2026-12-26T00:00:00.000000Z"
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.10")
            pid = graph.upsert_port(hid, "tcp", 80, "open", service_name="http", product="<script>alert(1)</script>")
            vid = graph.upsert_vhost(pid, "", source="default")
            graph.upsert_endpoint(pid, vid, "GET", "/", status_code=200)
            h1 = render_html_report(graph, generated_at=ts)
            h2 = render_html_report(graph, generated_at=ts)
            self.assertEqual(h1, h2)
            self.assertNotIn("<script>alert(1)</script>", h1)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h1)

            with tempfile.TemporaryDirectory() as tmp:
                out = write_html_report(graph, Path(tmp) / "report.html", generated_at=ts)
                self.assertTrue(out.exists())

    def test_cli_provenance_watch_dry_run_and_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "p3.db")
            parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
            with AssetGraph(db) as graph:
                sid = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
                graph.ingest_parsed_scan(sid, parsed)
                pid = int(graph.conn.execute("SELECT id FROM port WHERE portid=80 LIMIT 1").fetchone()["id"])
                vid = int(graph.conn.execute("SELECT id FROM vhost WHERE port_id=? AND name=''", (pid,)).fetchone()["id"])
                eid = graph.upsert_endpoint(pid, vid, "GET", "/health", status_code=200)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_prov = cli_main(["provenance", "--db", db, "--endpoint-id", str(eid), "--json"])
            self.assertEqual(rc_prov, 0)
            self.assertEqual(json.loads(out_buf.getvalue())["chain"]["endpoint_id"], eid)

            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_watch = cli_main(
                    ["watch", "--db", db, "--scope", "10.0.0.0/24", "--once", "--dry-run", "--json", "--lock-file", str(Path(tmp) / "w.lock"), "10.0.0.10"]
                )
            self.assertEqual(rc_watch, 0)
            self.assertTrue(json.loads(out_buf.getvalue())["dry_run"])

            html_out = Path(tmp) / "out.html"
            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_rep = cli_main(["report", "--db", db, "--format", "html", "--out", str(html_out), "--json"])
            self.assertEqual(rc_rep, 0)
            self.assertTrue(html_out.exists())


if __name__ == "__main__":
    unittest.main()
