"""Unit and CLI tests for SARIF 2.1.0 report export (v0.2.0)."""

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
from netstitch.graph import AssetGraph
from netstitch.report import build_sarif_dict, render_sarif_report, write_sarif_report


class TestSarifReport(unittest.TestCase):
    def test_sarif_structure_determinism_and_all_rule_types(self) -> None:
        with AssetGraph(":memory:") as graph:
            hid = graph.upsert_host("10.0.0.20")
            pid = graph.upsert_port(hid, "tcp", 8443, "open", service_name="http", tunnel="ssl", product="nginx", version="1.24")
            vid = graph.upsert_vhost(pid, "api.lab.local", source="san")
            graph.upsert_endpoint(pid, vid, "GET", "/health", status_code=200)
            graph.record_asymmetric_finding(hid, pid, "ASYM_FILTERED", {"nmap_state": "filtered", "probe_verified": "https"})
            graph.record_change("oos:1", "out_of_scope_seen", "evil.example")

            d1 = build_sarif_dict(graph)
            s1 = render_sarif_report(graph)
            s2 = render_sarif_report(graph)
            self.assertEqual(s1, s2)
            self.assertEqual(d1["version"], "2.1.0")
            self.assertIn("sarif-2.1.0.json", d1["$schema"])

            run = d1["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "NetStitch")
            rule_ids = {r["ruleId"] for r in run["results"]}
            self.assertEqual(rule_ids, {"NS-ASYM-FILTERED", "NS-OUT-OF-SCOPE", "NS-WEB-SURFACE"})
            for res in run["results"]:
                self.assertIn("netstitchId", res["partialFingerprints"])
                self.assertIn("uri", res["locations"][0]["physicalLocation"]["artifactLocation"])

            with tempfile.TemporaryDirectory() as tmp:
                out_path = write_sarif_report(graph, Path(tmp) / "out.sarif")
                self.assertEqual(out_path.read_text(encoding="utf-8"), s1)

    def test_cli_report_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "sarif.db")
            out_file = Path(tmp) / "netstitch.sarif"
            with AssetGraph(db) as graph:
                hid = graph.upsert_host("2001:db8::5")
                pid = graph.upsert_port(hid, "tcp", 443, "open", service_name="https")
                vid = graph.upsert_vhost(pid, "", source="default")
                graph.upsert_endpoint(pid, vid, "GET", "/", status_code=200)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(["report", "--db", db, "--format", "sarif", "--out", str(out_file), "--json"])
            self.assertEqual(rc, 0)
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")
            self.assertIn("[2001:db8::5]:443", loaded["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])


if __name__ == "__main__":
    unittest.main()
