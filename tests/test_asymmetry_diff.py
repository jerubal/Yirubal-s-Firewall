"""Tests for asymmetry detection, scope-aware diff, reverse sync, and P2 CLI (FR-4, FR-11, FR-14)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.asymmetry import (
    detect_asymmetry_for_probe,
    detect_reason_diffs,
    select_filtered_candidates,
)
from netstitch.bridge import ReverseSyncWorker
from netstitch.cli import main as cli_main
from netstitch.diff import diff_scans, query_changes
from netstitch.graph import AssetGraph
from netstitch.nmap import parse_nmap_xml
from netstitch.probe import FingerprintResult
from netstitch.scope import ScopeAllowlist


class TestAsymmetryAndDiff(unittest.TestCase):
    def test_filtered_selection_and_all_three_asymmetry_kinds(self) -> None:
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.40")
            p80 = graph.upsert_port(hid, "tcp", 80, "filtered", reason="no-response")
            p22 = graph.upsert_port(hid, "tcp", 22, "filtered", reason="no-response")
            p8080 = graph.upsert_port(hid, "tcp", 8080, "open", reason="syn-ack")

            # Default selects only curated web ports (80, not 22).
            default_cands = select_filtered_candidates(graph)
            self.assertEqual([c["portid"] for c in default_cands], [80])
            explicit_cands = select_filtered_candidates(graph, explicit_ports=[22])
            self.assertEqual([c["portid"] for c in explicit_cands], [22])

            # (a) ASYM_FILTERED
            res_http = FingerprintResult("10.0.0.40", "10.0.0.40", 80, "http", status_code=200, method_used="options_*")
            self.assertEqual(
                detect_asymmetry_for_probe(
                    graph, hid, p80, addr="10.0.0.40", portid=80,
                    nmap_state="filtered", nmap_reason="no-response", probe_result=res_http,
                ),
                "ASYM_FILTERED",
            )
            # Duplicate call collapses cleanly.
            detect_asymmetry_for_probe(
                graph, hid, p80, addr="10.0.0.40", portid=80,
                nmap_state="filtered", nmap_reason="no-response", probe_result=res_http,
            )

            # (b) ASYM_OPEN_DROP
            res_drop = FingerprintResult("10.0.0.40", "10.0.0.40", 8080, "unknown", connection_error="ConnectionResetError")
            self.assertEqual(
                detect_asymmetry_for_probe(
                    graph, hid, p8080, addr="10.0.0.40", portid=8080,
                    nmap_state="open", nmap_reason="syn-ack", probe_result=res_drop,
                ),
                "ASYM_OPEN_DROP",
            )

            # (c) ASYM_REASON_DIFF across two scan passes
            s1 = graph.create_scan(profile="full_state", port_spec="80", scope=["10.0.0.40"])
            s2 = graph.create_scan(profile="full_state", port_spec="80", scope=["10.0.0.40"])
            graph.conn.execute(
                "INSERT INTO scan_port (scan_id, port_id, state, reason, service_name, version) VALUES (?, ?, 'filtered', 'no-response', 'http', NULL)",
                (s1, p80),
            )
            graph.conn.execute(
                "INSERT INTO scan_port (scan_id, port_id, state, reason, service_name, version) VALUES (?, ?, 'filtered', 'admin-prohibited', 'http', NULL)",
                (s2, p80),
            )
            diffs = detect_reason_diffs(graph, s1, s2)
            self.assertEqual(len(diffs), 1)
            self.assertEqual(diffs[0]["reason_a"], "no-response")
            self.assertEqual(diffs[0]["reason_b"], "admin-prohibited")
            self.assertEqual(graph.row_counts()["asymmetric_finding"], 3)

    def test_scan_scope_aware_diff_and_dedup(self) -> None:
        with AssetGraph(":memory:") as graph:
            h1 = graph.upsert_host("10.0.0.10")
            p80 = graph.upsert_port(h1, "tcp", 80, "open", service_name="http", version="1.18")
            p443 = graph.upsert_port(h1, "tcp", 443, "open", service_name="https", version="1.18")
            p9000 = graph.upsert_port(h1, "tcp", 9000, "open", service_name="http", version="1.0")

            s1 = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
            graph.conn.execute("INSERT INTO scan_host VALUES (?, ?, '', 'up')", (s1, h1))
            graph.conn.executemany(
                "INSERT INTO scan_port VALUES (?, ?, 'open', 'syn-ack', 'http', ?)",
                [(s1, p80, "1.18"), (s1, p443, "1.18"), (s1, p9000, "1.0")],
            )

            # Partial follow-up (-p 80): updates 80 version, does NOT mark 443 or 9000 gone!
            s2_partial = graph.create_scan(profile="standard", port_spec="80", scope=["10.0.0.0/24"])
            graph.conn.execute("INSERT INTO scan_host VALUES (?, ?, '', 'up')", (s2_partial, h1))
            graph.conn.execute(
                "INSERT INTO scan_port VALUES (?, ?, 'open', 'syn-ack', 'http', '1.24')",
                (s2_partial, p80),
            )
            ev_partial = diff_scans(graph, s1, s2_partial)
            self.assertEqual([(e["kind"], e["subject"]) for e in ev_partial], [("service_version_changed", "10.0.0.10:80/tcp")])

            # Full follow-up (top-1000): removes 9000, emits gone_port cleanly.
            s3_full = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
            graph.conn.execute("INSERT INTO scan_host VALUES (?, ?, '', 'up')", (s3_full, h1))
            graph.conn.executemany(
                "INSERT INTO scan_port VALUES (?, ?, 'open', 'syn-ack', 'http', ?)",
                [(s3_full, p80, "1.24"), (s3_full, p443, "1.18")],
            )
            ev_full = diff_scans(graph, s1, s3_full)
            kinds_subjects = {(e["kind"], e["subject"]) for e in ev_full}
            self.assertIn(("gone_port", "10.0.0.10:9000/tcp"), kinds_subjects)
            self.assertIn(("service_version_changed", "10.0.0.10:80/tcp"), kinds_subjects)

            # Re-running diff inserts zero duplicates.
            ev_dup = diff_scans(graph, s1, s3_full)
            self.assertTrue(all(not e["inserted"] for e in ev_dup))

            # Time-window query.
            now = datetime.now(timezone.utc)
            recent = query_changes(graph, since="1h", now=now)
            self.assertGreaterEqual(len(recent), 3)

            # Full-state transition: open -> closed emits gone_port; filtered -> open emits new_port.
            p_filt = graph.upsert_port(h1, "tcp", 8080, "filtered", reason="no-response")
            s4 = graph.create_scan(profile="full_state", port_spec="80,8080", scope=["10.0.0.0/24"])
            s5 = graph.create_scan(profile="full_state", port_spec="80,8080", scope=["10.0.0.0/24"])
            graph.conn.executemany(
                "INSERT INTO scan_port VALUES (?, ?, ?, 'syn-ack', 'http', '1.0')",
                [(s4, p80, "open"), (s4, p_filt, "filtered")],
            )
            graph.conn.executemany(
                "INSERT INTO scan_port VALUES (?, ?, ?, 'reset', 'http', '1.0')",
                [(s5, p80, "closed"), (s5, p_filt, "open")],
            )
            ev_state = {(e["kind"], e["subject"]) for e in diff_scans(graph, s4, s5)}
            self.assertIn(("gone_port", "10.0.0.10:80/tcp"), ev_state)
            self.assertIn(("new_port", "10.0.0.10:8080/tcp"), ev_state)

    def test_reverse_sync_worker_in_scope_and_out_of_scope(self) -> None:
        xml_bytes = (FIXTURES / "nmap_104_basic.xml").read_bytes()
        calls: list[list[str]] = []

        def fake_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=xml_bytes, stderr=b"")

        scope = ScopeAllowlist(["10.0.0.0/24"])
        with AssetGraph(":memory:") as graph:
            worker = ReverseSyncWorker(graph, scope, subprocess_runner=fake_runner)
            self.assertIsNone(worker.process_one("192.168.99.9", (80,), "redirect", None))
            self.assertEqual(len(calls), 0)  # zero network/subprocess execution

            scan_id = worker.process_one("10.0.0.10", (80, 443), "redirect", "http://10.0.0.5/")
            self.assertIsNotNone(scan_id)
            self.assertEqual(len(calls), 1)
            self.assertIn("http-title", calls[0])
            self.assertEqual(calls[0][-2:], ["--", "10.0.0.10"])
            self.assertEqual(worker.completed_runs, 1)

    def test_cli_probe_dry_run_and_diff_with_oplog(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "eng.db")
            oplog_path = str(Path(tmp) / "ops.jsonl")
            with AssetGraph(db) as graph:
                s1 = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
                graph.ingest_parsed_scan(s1, parsed)
                s2 = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
                graph.ingest_parsed_scan(s2, parsed)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_probe = cli_main(
                    ["probe", "--db", db, "--scope", "10.0.0.0/24", "--dry-run", "--json", "--oplog", oplog_path]
                )
            self.assertEqual(rc_probe, 0)
            probe_data = json.loads(out_buf.getvalue())
            self.assertTrue(probe_data["dry_run"])
            self.assertGreaterEqual(len(probe_data["planned"]), 4)

            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_diff = cli_main(
                    ["diff", "--db", db, "--before", "1", "--after", "2", "--json", "--oplog", oplog_path]
                )
            self.assertEqual(rc_diff, 0)
            diff_data = json.loads(out_buf.getvalue())
            self.assertEqual(diff_data["events"], [])
            self.assertTrue(Path(oplog_path).exists())


if __name__ == "__main__":
    unittest.main()
