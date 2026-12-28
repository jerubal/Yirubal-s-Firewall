"""Tests for deterministic Markdown report and CLI entrypoint (FR-16, FR-18, NFR-4)."""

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
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.cli import main as cli_main
from netstitch.graph import AssetGraph
from netstitch.nmap import parse_nmap_xml
from netstitch.report import render_markdown_report, write_markdown_report


class TestReportAndCLI(unittest.TestCase):
    def test_deterministic_markdown_report(self) -> None:
        parsed = parse_nmap_xml((FIXTURES / "nmap_104_basic.xml").read_bytes())
        san_parsed = parse_nmap_xml((FIXTURES / "nmap_105_san_structured.xml").read_bytes())
        ts = "2026-12-26T00:00:00.000000Z"

        with AssetGraph(":memory:") as graph:
            s1 = graph.create_scan(
                profile="standard",
                port_spec="top-1000",
                scope=["10.0.0.0/24"],
                exclude=["10.0.0.1"],
                started_at=ts,
            )
            graph.ingest_parsed_scan(s1, parsed, seen_at=ts)
            graph.ingest_parsed_scan(s1, san_parsed, seen_at=ts)
            graph.finish_scan(s1, exit_code=0, finished_at=ts)

            md1 = render_markdown_report(graph, generated_at=ts)
            md2 = render_markdown_report(graph, generated_at=ts)
            self.assertEqual(md1, md2)
            self.assertIn("10.0.0.10", md1)
            self.assertIn("api.example.com", md1)
            self.assertIn("Not run in this engagement.", md1)  # P2/P3 empty sections

            with tempfile.TemporaryDirectory() as tmp:
                out = write_markdown_report(graph, Path(tmp) / "report.md", generated_at=ts)
                self.assertEqual(out.read_text(encoding="utf-8"), md1)

    def test_cli_version_flag(self) -> None:
        out_buf = io.StringIO()
        with redirect_stdout(out_buf), self.assertRaises(SystemExit) as ctx:
            cli_main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("netstitch 0.3.0", out_buf.getvalue())

    def test_cli_scan_dry_run_and_report_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "eng.db")
            out_buf = io.StringIO()
            err_buf = io.StringIO()

            # Empty scope fails closed.
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_empty = cli_main(["scan", "--db", db, "10.0.0.10"])
            self.assertEqual(rc_empty, 2)

            # Dry-run with --json succeeds and prints argv.
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_dry = cli_main(
                    ["scan", "--db", db, "--scope", "10.0.0.0/24", "--dry-run", "--json", "10.0.0.10"]
                )
            self.assertEqual(rc_dry, 0)
            data = json.loads(out_buf.getvalue())
            self.assertTrue(data["dry_run"])
            self.assertEqual(data["argv"][-2:], ["--", "10.0.0.10"])

            # Report to file with --json.
            report_file = Path(tmp) / "out.md"
            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_rep = cli_main(["report", "--db", db, "--out", str(report_file), "--json"])
            self.assertEqual(rc_rep, 0)
            self.assertTrue(report_file.exists())
            rep_data = json.loads(out_buf.getvalue())
            self.assertEqual(rep_data["command"], "report")

            # Serve refuses non-loopback without override.
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_srv = cli_main(["serve", "--db", db, "--scope", "10.0.0.0/24", "--bind", "0.0.0.0"])
            self.assertEqual(rc_srv, 2)


if __name__ == "__main__":
    unittest.main()
