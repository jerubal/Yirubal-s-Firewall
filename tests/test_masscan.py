"""Unit and CLI tests for the Masscan JSON/JSONL fast-sweep adapter (NFR-8)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.cli import main as cli_main
from netstitch.discovery import ingest_masscan_file, parse_masscan_json
from netstitch.graph import AssetGraph
from netstitch.nmap.parser import ParseError
from netstitch.scope import ScopeAllowlist


class TestMasscanAdapter(unittest.TestCase):
    def test_parse_json_array_and_streaming_jsonl(self) -> None:
        arr = json.dumps(
            [
                {
                    "ip": "10.0.0.10",
                    "timestamp": "1700000000",
                    "ports": [
                        {"port": 8081, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64},
                        {"port": 80, "proto": "tcp", "status": "open", "service": {"name": "http", "banner": "nginx"}},
                    ],
                },
                {
                    "ip": "::ffff:10.0.0.10",
                    "ports": [{"port": 80, "proto": "tcp", "status": "open", "service": {"name": "http", "banner": "nginx"}}],
                },
                {"finished": 1},
            ]
        )
        parsed_arr = parse_masscan_json(arr)
        self.assertEqual(parsed_arr.scanner, "masscan")
        self.assertEqual(len(parsed_arr.hosts), 1)
        self.assertEqual([p.portid for p in parsed_arr.hosts[0].ports], [80, 8081])

        streaming = """[
{"ip": "10.0.0.20", "ports": [{"port": 8443, "proto": "tcp", "status": "open"}]},
{"ip": "2001:db8::9", "ports": [{"port": 443, "proto": "tcp", "status": "open"}]},
{"finished": 1}
]"""
        parsed_stream = parse_masscan_json(streaming)
        self.assertEqual([h.addr for h in parsed_stream.hosts], ["10.0.0.20", "2001:db8::9"])

    def test_parse_errors_on_malformed_records(self) -> None:
        self.assertEqual(parse_masscan_json("   ").hosts, ())
        for bad in (
            "not json",
            '[{"ip": "bad-ip", "ports": []}]',
            '[{"ip": "10.0.0.1", "ports": [{"port": 99999}]}]',
            '[{"ip": "10.0.0.1", "ports": [{"port": 80, "proto": "sctp"}]}]',
            '[{"ip": "10.0.0.1"}]',
            "[123]",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ParseError):
                    parse_masscan_json(bad)

    def test_ingest_enforces_scope_and_is_idempotent(self) -> None:
        payload = """[
{"ip": "10.0.0.10", "ports": [{"port": 8081, "proto": "tcp", "status": "open"}]},
{"ip": "10.0.0.1", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
{"ip": "192.168.1.50", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]}
]"""
        scope = ScopeAllowlist(["10.0.0.0/24"], exclude=["10.0.0.1"])
        with tempfile.TemporaryDirectory() as tmp:
            mf = Path(tmp) / "masscan.json"
            mf.write_text(payload, encoding="utf-8")

            with AssetGraph(":memory:") as graph:
                _, c1 = ingest_masscan_file(mf, scope=scope, graph=graph)
                _, c2 = ingest_masscan_file(mf, scope=scope, graph=graph)
                self.assertEqual(c1["hosts"], 1)
                self.assertEqual(c1["handoffs_enqueued"], 1)  # 8081 -> http via curated map!
                self.assertEqual(c1["skipped_out_of_scope"], 2)  # .1 excluded + 192.168.1.50 out of scope
                self.assertEqual(c2["handoffs_enqueued"], 0)  # idempotent!
                self.assertEqual(graph.row_counts()["host"], 1)
                self.assertEqual(graph.row_counts()["scope_check"], 6)

            # CLI test
            db = str(Path(tmp) / "mc.db")
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(["import-masscan", str(mf), "--db", db, "--scope", "10.0.0.0/24", "--exclude", "10.0.0.1", "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(out_buf.getvalue())
            self.assertEqual(data["command"], "import-masscan")
            self.assertEqual(data["counts"]["skipped_out_of_scope"], 2)


if __name__ == "__main__":
    unittest.main()
