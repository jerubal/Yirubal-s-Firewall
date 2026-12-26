"""Unit and safety tests for netstitch.scope (C1 / FR-17)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from unittest.mock import patch

from netstitch.scope import (
    ScopeAllowlist,
    ScopeError,
    validate_nmap_target,
    validate_port_list,
)
from netstitch.scope.matcher import _default_resolver, normalize_ip


class TestScopeAllowlist(unittest.TestCase):
    def test_empty_scope_fails_closed(self) -> None:
        scope = ScopeAllowlist([])
        self.assertTrue(scope.is_empty)
        with self.assertRaises(ScopeError):
            scope.require_non_empty()
        d = scope.check_target("10.0.0.5")
        self.assertFalse(d.allowed)
        self.assertEqual(d.rule_matched, "empty_scope_fail_closed")

    def test_invalid_rules_rejected(self) -> None:
        for bad in ("-p80", "foo.*.example.com", "*.bad host", ".example.com", "10.0.0.999/24", "not..domain"):
            with self.subTest(rule=bad):
                with self.assertRaises(ScopeError):
                    ScopeAllowlist([bad])

    def test_ipv4_cidr_and_exclude_precedence(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24"], exclude=["10.0.0.1", "10.0.0.128/25"])
        self.assertTrue(scope.check_target("10.0.0.5").allowed)
        excl_single = scope.check_target("10.0.0.1")
        self.assertFalse(excl_single.allowed)
        self.assertTrue(excl_single.rule_matched.startswith("exclude:"))
        self.assertFalse(scope.check_target("10.0.0.200").allowed)
        self.assertFalse(scope.check_target("192.168.1.5").allowed)

    def test_ipv6_and_ipv4_mapped_ipv6_normalization(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24", "2001:db8::/32"], exclude=["::ffff:10.0.0.1/128"])
        self.assertEqual(str(normalize_ip("::ffff:10.0.0.5")), "10.0.0.5")
        self.assertEqual(str(normalize_ip("[2001:db8::1]")), "2001:db8::1")
        self.assertTrue(scope.check_target("::ffff:10.0.0.5").allowed)
        self.assertFalse(scope.check_target("::ffff:10.0.0.1").allowed)
        self.assertTrue(scope.check_target("[2001:db8::42]").allowed)
        self.assertFalse(scope.check_target("2001:db9::1").allowed)

    def test_ipv4_mapped_ipv6_cidr_in_exclude(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24"], exclude=["::ffff:10.0.0.0/120"])
        self.assertFalse(scope.check_target("10.0.0.10").allowed)

    def test_wildcard_and_exact_domain_rules(self) -> None:
        def fake_dns(host: str) -> list[str]:
            return ["93.184.216.34"]

        wild_only = ScopeAllowlist(["*.example.com"], resolver=fake_dns)
        self.assertTrue(wild_only.check_target("api.example.com").allowed)
        self.assertTrue(wild_only.check_target("a.b.example.com.").allowed)
        self.assertFalse(wild_only.check_target("example.com").allowed)

        exact_only = ScopeAllowlist(["example.com"], exclude=["admin.example.com"], resolver=fake_dns)
        self.assertTrue(exact_only.check_target("EXAMPLE.COM").allowed)
        self.assertFalse(exact_only.check_target("sub.example.com").allowed)

    def test_domain_exclude_blocks_without_dns_lookup(self) -> None:
        called = False

        def fail_if_called(host: str) -> list[str]:
            nonlocal called
            called = True
            return ["93.184.216.34"]

        scope = ScopeAllowlist(["*.example.com"], exclude=["secret.example.com"], resolver=fail_if_called)
        d = scope.check_target("secret.example.com")
        self.assertFalse(d.allowed)
        self.assertFalse(called)

    def test_dns_rebinding_to_non_global_ips_blocked(self) -> None:
        for evil_ip in ("127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "10.0.0.5", "::1"):
            with self.subTest(evil_ip=evil_ip):
                scope = ScopeAllowlist(["example.com"], resolver=lambda _h, ip=evil_ip: [ip])
                d = scope.check_target("example.com")
                self.assertFalse(d.allowed)
                self.assertEqual(d.rule_matched, "dns_rebinding_non_global")

    def test_dns_rebinding_allowed_when_ip_explicitly_in_scope(self) -> None:
        scope = ScopeAllowlist(["lab.local", "10.0.0.0/24"], resolver=lambda _h: ["10.0.0.10"])
        d = scope.check_target("lab.local")
        self.assertTrue(d.allowed)
        self.assertEqual(d.resolved_ip, "10.0.0.10")

    def test_dns_resolution_failure_and_empty_and_invalid_ip(self) -> None:
        def raises_err(_h: str) -> list[str]:
            raise OSError("NXDOMAIN")

        s1 = ScopeAllowlist(["example.com"], resolver=raises_err)
        self.assertEqual(s1.check_target("example.com").rule_matched, "dns_resolution_failed")

        s2 = ScopeAllowlist(["example.com"], resolver=lambda _h: [])
        self.assertEqual(s2.check_target("example.com").rule_matched, "dns_resolution_failed")

        s3 = ScopeAllowlist(["example.com"], resolver=lambda _h: ["not-an-ip"])
        self.assertEqual(s3.check_target("example.com").rule_matched, "invalid_resolved_ip")

    def test_hostname_matched_via_ip_allowlist_and_mixed_answers_denied(self) -> None:
        scope_ok = ScopeAllowlist(["10.0.0.0/24"], resolver=lambda _h: ["10.0.0.5"])
        self.assertTrue(scope_ok.check_target("internal.corp").allowed)

        scope_mixed = ScopeAllowlist(["10.0.0.0/24"], resolver=lambda _h: ["10.0.0.5", "93.184.216.34"])
        self.assertFalse(scope_mixed.check_target("dual.corp").allowed)

        scope_excl_ip = ScopeAllowlist(
            ["example.com"],
            exclude=["93.184.216.34"],
            resolver=lambda _h: ["93.184.216.34"],
        )
        self.assertFalse(scope_excl_ip.check_target("example.com").allowed)

    def test_check_url_and_invalid_targets(self) -> None:
        scope = ScopeAllowlist(["10.0.0.0/24", "2001:db8::/32"])
        self.assertTrue(scope.check_url("https://10.0.0.5:8443/api").allowed)
        self.assertTrue(scope.check_url("http://[2001:db8::1]:8080/").allowed)
        self.assertFalse(scope.check_url("file:///etc/passwd").allowed)
        self.assertFalse(scope.check_url("http://10.0.0.5:99999/").allowed)
        self.assertFalse(scope.check_url("http://[::1").allowed)
        self.assertFalse(scope.check_target("--script=evil").allowed)
        self.assertFalse(scope.check_target("10.0.0.5/extra").allowed)
        self.assertFalse(scope.check_target("bad\nhost").allowed)
        self.assertFalse(scope.check_target("bad..host").allowed)
        self.assertFalse(scope.check_target("").allowed)
        self.assertFalse(scope.check_target("a." * 130 + "com").allowed)

    def test_default_resolver_deduplicates_addresses(self) -> None:
        fake_infos = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]
        with patch("socket.getaddrinfo", return_value=fake_infos):
            self.assertEqual(
                _default_resolver("example.com"),
                ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
            )

    def test_validate_nmap_target_and_ports(self) -> None:
        self.assertEqual(validate_nmap_target("10.0.0.0/24"), "10.0.0.0/24")
        self.assertEqual(validate_nmap_target("api.example.com."), "api.example.com")
        self.assertEqual(validate_nmap_target("::ffff:10.0.0.5"), "10.0.0.5")
        for bad in ("", "-iL", "-p80", "10.0.0.1;id", "10.0.0.999/24", "bad host", "not..host"):
            with self.subTest(bad=bad):
                with self.assertRaises(ScopeError):
                    validate_nmap_target(bad)

        self.assertEqual(validate_port_list([80, 443, 80, 8443]), (80, 443, 8443))
        for bad_ports in ([], [0], [65536], [True], ["80"]):
            with self.subTest(bad_ports=bad_ports):
                with self.assertRaises(ScopeError):
                    validate_port_list(bad_ports)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
