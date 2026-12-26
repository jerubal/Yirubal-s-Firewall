"""Unit tests for netstitch.graph (FR-5, FR-6, NFR-3, Invariants I-1..I-3)."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.graph import AssetGraph, SCHEMA_VERSION, canonical_json
from netstitch.models import ScopeDecision
from netstitch.nmap import parse_nmap_xml


class TestAssetGraph(unittest.TestCase):
    def test_idempotent_ingest_and_first_seen_preserved(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
        t1 = "2026-12-01T00:00:00.000000Z"
        t2 = "2026-12-01T01:00:00.000000Z"

        with AssetGraph(":memory:") as graph:
            self.assertEqual(graph.schema_version, SCHEMA_VERSION)
            s1 = graph.create_scan(
                profile="standard",
                port_spec="top-1000",
                scope=["10.0.0.0/24", "2001:db8::/32"],
                argv=["nmap", "-Pn", "-sV", "--open"],
                started_at=t1,
            )
            graph.ingest_parsed_scan(s1, parsed, seen_at=t1)
            graph.finish_scan(s1, exit_code=0, finished_at=t1)
            counts1 = graph.row_counts()

            # Re-running the same scan updates last_seen without duplicating rows.
            s2 = graph.create_scan(
                profile="standard",
                port_spec="top-1000",
                scope=["10.0.0.0/24", "2001:db8::/32"],
                argv=["nmap", "-Pn", "-sV", "--open"],
                started_at=t2,
            )
            graph.ingest_parsed_scan(s2, parsed, seen_at=t2)
            graph.finish_scan(s2, exit_code=0, finished_at=t2)
            counts2 = graph.row_counts()

            self.assertEqual(counts1["host"], 2)
            self.assertEqual(counts2["host"], 2)
            self.assertEqual(counts1["port"], 6)
            self.assertEqual(counts2["port"], 6)
            self.assertEqual(counts1["vhost"], 6)  # one default '' sentinel per port
            self.assertEqual(counts2["vhost"], 6)
            # Open HTTP-ish ports: 80, 8443, 9200, 10250 on host1 + 443 on IPv6 host2 = 5.
            self.assertEqual(counts1["handoff"], 5)
            self.assertEqual(counts2["handoff"], 5)

            h = graph.conn.execute("SELECT first_seen, last_seen FROM host WHERE addr='10.0.0.10'").fetchone()
            self.assertEqual(h["first_seen"], t1)
            self.assertEqual(h["last_seen"], t2)

            # Verify IPv6 handoff URL is bracketed properly.
            urls = {r["url"] for r in graph.conn.execute("SELECT url FROM handoff").fetchall()}
            self.assertIn("https://[2001:db8::5]:443/", urls)
            self.assertIn("https://10.0.0.10:10250/", urls)
            self.assertIn("http://10.0.0.10:9200/", urls)

    def test_version_update_preserves_first_seen(self) -> None:
        t1 = "2026-12-01T00:00:00.000000Z"
        t2 = "2026-12-01T02:00:00.000000Z"
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.5", seen_at=t1)
            graph.upsert_port(hid, "tcp", 80, "open", service_name="http", product="nginx", version="1.18.0", seen_at=t1)
            graph.upsert_port(hid, "tcp", 80, "open", service_name="http", product="nginx", version="1.24.0", seen_at=t2)
            row = graph.conn.execute(
                "SELECT version, first_seen, last_seen FROM port WHERE host_id=? AND portid=80",
                (hid,),
            ).fetchone()
            self.assertEqual(row["version"], "1.24.0")
            self.assertEqual(row["first_seen"], t1)
            self.assertEqual(row["last_seen"], t2)

    def test_handoff_lease_disjoint_ack_fail_retry_and_expiry(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
        base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

        with AssetGraph(":memory:") as graph:
            sid = graph.create_scan(profile="standard", port_spec="top-1000", scope=["10.0.0.0/24"])
            graph.ingest_parsed_scan(sid, parsed)

            batch1 = graph.lease_handoffs(limit=2, lease_seconds=60, now=base)
            batch2 = graph.lease_handoffs(limit=2, lease_seconds=60, now=base)
            self.assertEqual(len(batch1), 2)
            self.assertEqual(len(batch2), 2)
            self.assertTrue({r["id"] for r in batch1}.isdisjoint({r["id"] for r in batch2}))

            # Ack batch1, fail one in batch2, let the other in batch2 expire.
            self.assertEqual(graph.ack_handoffs([r["id"] for r in batch1]), 2)
            failed_id = batch2[0]["id"]
            expired_id = batch2[1]["id"]
            self.assertEqual(graph.fail_handoffs([(failed_id, "timeout")]), 1)

            # Before lease expiry, only the 1 unleased item is returned.
            still_pending = graph.lease_handoffs(limit=50, lease_seconds=60, now=base + timedelta(seconds=10))
            self.assertEqual(len(still_pending), 1)

            # After lease expiry, expired_id returns to pending; failed_id is NOT auto-retried.
            reclaimed = graph.lease_handoffs(limit=50, lease_seconds=60, now=base + timedelta(seconds=61))
            reclaimed_ids = {r["id"] for r in reclaimed}
            self.assertIn(expired_id, reclaimed_ids)
            self.assertNotIn(failed_id, reclaimed_ids)

            # Explicit operator retry re-queues failed_id.
            self.assertEqual(graph.retry_failed_handoffs([failed_id]), 1)
            retried = graph.lease_handoffs(limit=50, lease_seconds=60, now=base + timedelta(seconds=62))
            self.assertEqual([r["id"] for r in retried], [failed_id])

    def test_san_ingestion_and_sentinel_endpoint_uniqueness(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_105_san_structured.xml").read_bytes())
        with AssetGraph(":memory:") as graph:
            sid = graph.create_scan(profile="standard", port_spec="8443", scope=["10.0.0.0/24"])
            graph.ingest_parsed_scan(sid, parsed)
            port_id = int(graph.conn.execute("SELECT id FROM port LIMIT 1").fetchone()["id"])
            default_vhost_id = int(
                graph.conn.execute("SELECT id FROM vhost WHERE port_id=? AND name=''", (port_id,)).fetchone()["id"]
            )
            graph.upsert_endpoint(port_id, default_vhost_id, "get", "/", status_code=200)
            graph.upsert_endpoint(port_id, default_vhost_id, "GET", "/", status_code=200)
            self.assertEqual(graph.row_counts()["endpoint"], 1)

            san_rows = graph.conn.execute(
                "SELECT name, is_wildcard FROM vhost WHERE source='san' ORDER BY name"
            ).fetchall()
            self.assertEqual(
                [(r["name"], r["is_wildcard"]) for r in san_rows],
                [("*.dev.example.com", 1), ("10.0.0.20", 0), ("api.example.com", 0)],
            )

    def test_invariants_foreign_keys_and_canonical_dedup(self) -> None:
        with AssetGraph(":memory:") as graph:
            # I-1: handoff without valid port_id rejected by FK.
            with self.assertRaises(sqlite3.IntegrityError):
                graph.enqueue_handoff(99999, "http://10.0.0.5:80/", "")

            # I-2: endpoint without valid port_id/vhost_id rejected by FK.
            with self.assertRaises(sqlite3.IntegrityError):
                graph.upsert_endpoint(99999, 99999, "GET", "/")

            # I-3: scope check audit recording.
            decision = ScopeDecision("10.0.0.5", "10.0.0.5", True, "allow:10.0.0.0/24", "ok")
            graph.record_scope_check(decision, action="nmap")
            self.assertEqual(graph.row_counts()["scope_check"], 1)

            # Canonical JSON deduplicates asymmetric_finding regardless of dict key order.
            hid = graph.upsert_host("10.0.0.5")
            pid = graph.upsert_port(hid, "tcp", 80, "filtered", reason="no-response")
            self.assertTrue(graph.record_asymmetric_finding(hid, pid, "ASYM_FILTERED", {"b": 2, "a": 1}))
            self.assertFalse(graph.record_asymmetric_finding(hid, pid, "ASYM_FILTERED", {"a": 1, "b": 2}))
            self.assertEqual(canonical_json({"b": 2, "a": 1}), '{"a":1,"b":2}')

            # Append-only change deduplication.
            self.assertTrue(graph.record_change("k1", "new_port", "10.0.0.5:80"))
            self.assertFalse(graph.record_change("k1", "new_port", "10.0.0.5:80"))

    def test_file_backed_wal_db_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "engagement.db"
            with AssetGraph(db_path) as graph:
                mode = graph.conn.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(mode.lower(), "wal")
                try:
                    with graph.transaction():
                        graph.conn.execute(
                            "INSERT INTO host (addr, first_seen, last_seen) VALUES ('10.0.0.9', 't', 't')"
                        )
                        raise RuntimeError("simulated mid-scan crash")
                except RuntimeError:
                    pass
                self.assertEqual(graph.row_counts()["host"], 0)
            self.assertTrue(db_path.exists())


if __name__ == "__main__":
    unittest.main()
