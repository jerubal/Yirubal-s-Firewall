"""Tests for TOML config loader and Nmap execution wrapper (FR-1, FR-17, FR-18)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.config import ConfigError, NetStitchConfig, load_config
from netstitch.graph import AssetGraph
from netstitch.nmap.runner import NmapExecutionError, build_nmap_argv, run_nmap_scan
from netstitch.scope import ScopeAllowlist, ScopeError


class TestConfig(unittest.TestCase):
    def test_load_valid_toml_config(self) -> None:
        toml_text = """
scope = ["10.0.0.0/24"]
exclude = ["10.0.0.1"]
db_path = "eng.db"

[rate_limits]
concurrency = 4
per_host_delay_ms = 200
jitter_ms = 25

[nmap]
profile = "full_state"
port_spec = "80,443,8443"
max_rate = 50
scan_delay_ms = 150
timing = "T2"
script_timeout = "20s"
timeout_seconds = 120

[port_scheme_map]
"8181" = "https"

[bridge]
bind = "127.0.0.1"
port = 9765
lease_seconds = 45
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "netstitch.toml"
            p.write_text(toml_text, encoding="utf-8")
            cfg = load_config(p)
            self.assertEqual(cfg.scope, ("10.0.0.0/24",))
            self.assertEqual(cfg.exclude, ("10.0.0.1",))
            self.assertEqual(cfg.concurrency, 4)
            self.assertEqual(cfg.nmap_profile, "full_state")
            self.assertEqual(cfg.nmap_port_spec, "80,443,8443")
            self.assertEqual(cfg.port_scheme_map[8181], "https")
            self.assertEqual(cfg.port_scheme_map[10250], "https")  # inherited default
            self.assertEqual(cfg.bridge_port, 9765)

    def test_reject_wordlist_and_invalid_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_wl = Path(tmp) / "wl.toml"
            bad_wl.write_text('wordlist_paths = ["/tmp/w.txt"]\n', encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_wl)

            bad_toml = Path(tmp) / "bad.toml"
            bad_toml.write_text("not valid = [toml", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_toml)

            with self.assertRaises(ConfigError):
                load_config(Path(tmp) / "missing.toml")

        with self.assertRaises(ConfigError):
            NetStitchConfig(nmap_profile="aggressive")
        with self.assertRaises(ConfigError):
            NetStitchConfig(bridge_port=70000)
        with self.assertRaises(ConfigError):
            NetStitchConfig(port_scheme_map={80: "ftp"})


class TestNmapRunner(unittest.TestCase):
    def test_build_nmap_argv_profiles_and_safety(self) -> None:
        std = build_nmap_argv(["10.0.0.0/24"], profile="standard", port_spec="top-1000")
        self.assertIn("--open", std)
        self.assertIn("--top-ports", std)
        self.assertIn("http-methods.test-all=false", std)
        self.assertEqual(std[-2:], ["--", "10.0.0.0/24"])

        full = build_nmap_argv(["10.0.0.5"], profile="full_state", port_spec="80,443,8000-8010")
        self.assertNotIn("--open", full)
        self.assertIn("-p", full)
        self.assertEqual(full[-2:], ["--", "10.0.0.5"])

        all_ports = build_nmap_argv(["10.0.0.5"], port_spec="all")
        self.assertIn("-p-", all_ports)

        for bad_target in ("-iL", "--script=evil"):
            with self.assertRaises(ScopeError):
                build_nmap_argv([bad_target])
        with self.assertRaises(ScopeError):
            build_nmap_argv(["10.0.0.5"], port_spec="80;id")
        with self.assertRaises(ScopeError):
            build_nmap_argv(["10.0.0.5"], port_spec="9000-8000")

    def test_dry_run_sends_zero_packets_and_records_scan(self) -> None:
        called = False

        def boom(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
            nonlocal called
            called = True
            raise AssertionError("subprocess must not run on --dry-run")

        scope = ScopeAllowlist(["10.0.0.0/24"], exclude=["10.0.0.1"])
        with AssetGraph(":memory:") as graph:
            scan_id, parsed, argv = run_nmap_scan(
                ["10.0.0.1", "10.0.0.10"],
                scope=scope,
                graph=graph,
                dry_run=True,
                subprocess_runner=boom,
            )
            self.assertFalse(called)
            self.assertIsNone(parsed)
            self.assertEqual(argv[-2:], ["--", "10.0.0.10"])
            self.assertEqual(graph.row_counts()["scan"], 1)
            self.assertEqual(graph.row_counts()["scope_check"], 2)
            self.assertEqual(graph.row_counts()["change"], 1)  # out_of_scope_seen for .1
            row = graph.conn.execute("SELECT argv_json, exit_code FROM scan WHERE id=?", (scan_id,)).fetchone()
            self.assertEqual(row["exit_code"], 0)
            self.assertIn("10.0.0.10", row["argv_json"])

    def test_cidr_scan_target_passes_nmap_exclude_and_denies_wider_cidr(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24"], exclude=["10.0.0.1", "10.0.0.250"])
        with AssetGraph(":memory:") as graph:
            # Valid /24 inside /24 allowlist with overlapping excludes -> allowed with --exclude.
            _, _, argv = run_nmap_scan(
                ["10.0.0.0/24"],
                scope=scope,
                graph=graph,
                dry_run=True,
            )
            self.assertIn("--exclude", argv)
            excl_idx = argv.index("--exclude")
            self.assertEqual(argv[excl_idx + 1], "10.0.0.1/32,10.0.0.250/32")
            self.assertEqual(argv[-2:], ["--", "10.0.0.0/24"])

            # Wider /16 CIDR than /24 allowlist -> denied.
            with self.assertRaises(ScopeError):
                run_nmap_scan(["10.0.0.0/16"], scope=scope, graph=graph, dry_run=True)

            # Hostname matched only via IP allowlist -> passes resolved IP to Nmap (anti-TOCTOU).
            _, _, argv_ip = run_nmap_scan(
                ["internal.corp"],
                scope=scope,
                graph=graph,
                dry_run=True,
                resolver=lambda _h: ["10.0.0.42"],
            )
            self.assertEqual(argv_ip[-2:], ["--", "10.0.0.42"])

            # Completely excluded CIDR -> denied.
            full_excl = ScopeAllowlist(["10.0.0.0/24"], exclude=["10.0.0.0/24"])
            with self.assertRaises(ScopeError):
                run_nmap_scan(["10.0.0.0/24"], scope=full_excl, graph=graph, dry_run=True)

    def test_successful_scan_ingests_and_failures_raise_loudly(self) -> None:
        xml_bytes = (FIXTURES / "nmap_104_basic.xml").read_bytes()
        scope = ScopeAllowlist(["10.0.0.0/24"])

        def ok_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(argv, 0, stdout=xml_bytes, stderr=b"")

        with AssetGraph(":memory:") as graph:
            scan_id, parsed, _ = run_nmap_scan(
                ["10.0.0.10"],
                scope=scope,
                graph=graph,
                subprocess_runner=ok_runner,
            )
            self.assertIsNotNone(parsed)
            self.assertEqual(graph.row_counts()["host"], 2)
            self.assertEqual(graph.row_counts()["handoff"], 5)
            self.assertEqual(
                graph.conn.execute("SELECT exit_code FROM scan WHERE id=?", (scan_id,)).fetchone()["exit_code"],
                0,
            )

            # Non-zero exit records stderr tail.
            def fail_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"requires root privileges")

            with self.assertRaises(NmapExecutionError) as ctx:
                run_nmap_scan(["10.0.0.10"], scope=scope, graph=graph, subprocess_runner=fail_runner)
            self.assertIn("requires root privileges", ctx.exception.stderr_tail)

            # Non-XML stdout raises NmapExecutionError.
            def bad_xml_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
                return subprocess.CompletedProcess(argv, 0, stdout=b"not xml", stderr=b"")

            with self.assertRaises(NmapExecutionError):
                run_nmap_scan(["10.0.0.10"], scope=scope, graph=graph, subprocess_runner=bad_xml_runner)

            # Timeout raises exit_code=124.
            def timeout_runner(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
                raise subprocess.TimeoutExpired(argv, 1, stderr=b"timed out mid-scan")

            with self.assertRaises(NmapExecutionError) as tctx:
                run_nmap_scan(["10.0.0.10"], scope=scope, graph=graph, subprocess_runner=timeout_runner)
            self.assertEqual(tctx.exception.exit_code, 124)

            # All targets denied fails closed.
            with self.assertRaises(ScopeError):
                run_nmap_scan(["192.168.1.1"], scope=scope, graph=graph, subprocess_runner=ok_runner)


if __name__ == "__main__":
    unittest.main()
