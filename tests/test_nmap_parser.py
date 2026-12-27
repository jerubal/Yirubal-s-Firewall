"""Unit and security tests for netstitch.nmap (FR-2, FR-3, NFR-6)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.nmap import ParseError, UnsafeXMLError, guess_scheme, parse_nmap_xml


class TestNmapParser(unittest.TestCase):
    def test_parse_nmap_104_basic(self) -> None:
        raw = (FIXTURES / "nmap_104_basic.xml").read_bytes()
        scan = parse_nmap_xml(raw)
        self.assertEqual(scan.xml_version, "1.04")
        self.assertEqual(scan.nmap_version, "7.80")
        self.assertEqual(len(scan.hosts), 2)

        h1 = scan.hosts[0]
        self.assertEqual(h1.addr, "10.0.0.10")
        self.assertEqual(h1.mac, "AA:BB:CC:DD:EE:01")
        self.assertEqual(h1.vendor, "LabVendor")
        self.assertEqual(h1.hostnames, ("web01.lab.local",))
        self.assertEqual(len(h1.ports), 5)

        p8443 = next(p for p in h1.ports if p.portid == 8443)
        self.assertEqual(p8443.service_name, "http")
        self.assertEqual(p8443.tunnel, "ssl")
        self.assertEqual(guess_scheme(p8443.portid, service_name=p8443.service_name, tunnel=p8443.tunnel), "https")

        p22 = next(p for p in h1.ports if p.portid == 22)
        self.assertEqual(p22.cpe, "cpe:/a:openbsd:openssh:8.2p1")
        self.assertEqual(p22.ostype, "Linux")

        h2 = scan.hosts[1]
        self.assertEqual(h2.addr, "2001:db8::5")
        self.assertEqual(h2.ostype, "Linux")
        self.assertEqual(h2.ports[0].service_name, "ssl/http")

    def test_parse_structured_san_and_ignore_ssl_enum_ciphers(self) -> None:
        raw = (FIXTURES / "nmap_105_san_structured.xml").read_text(encoding="utf-8")
        scan = parse_nmap_xml(raw)
        port = scan.hosts[0].ports[0]
        self.assertEqual(
            [(s.kind, s.value, s.is_wildcard) for s in port.sans],
            [
                ("dns", "api.example.com", False),
                ("dns", "*.dev.example.com", True),
                ("ip", "10.0.0.20", False),
            ],
        )

    def test_parse_flat_san_and_cn_fallback(self) -> None:
        raw = (FIXTURES / "nmap_105_san_flat.xml").read_text(encoding="utf-8")
        scan = parse_nmap_xml(raw)
        p443, p9443 = scan.hosts[0].ports
        self.assertEqual(
            [(s.kind, s.value, s.is_wildcard) for s in p443.sans],
            [
                ("dns", "portal.example.com", False),
                ("dns", "*.staging.example.com", True),
            ],
        )
        self.assertEqual(
            [(s.kind, s.value, s.is_wildcard) for s in p9443.sans],
            [("cn", "cn-only.example.com", False)],
        )

    def test_parse_alt_structured_san_layout(self) -> None:
        xml = """<?xml version="1.0"?>
        <!DOCTYPE nmaprun>
        <nmaprun scanner="nmap" version="7.94" xmloutputversion="1.05">
          <host>
            <status state="up"/>
            <address addr="::ffff:10.0.0.50" addrtype="ipv6"/>
            <ports>
              <port protocol="tcp" portid="443">
                <state state="open" reason="syn-ack"/>
                <script id="ssl-cert" output="">
                  <table key="subject_alt_name">
                    <elem key="dns">svc.example.com</elem>
                    <elem key="ip">10.0.0.50</elem>
                  </table>
                </script>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        scan = parse_nmap_xml(xml)
        self.assertEqual(scan.hosts[0].addr, "10.0.0.50")
        self.assertEqual(
            [(s.kind, s.value) for s in scan.hosts[0].ports[0].sans],
            [("dns", "svc.example.com"), ("ip", "10.0.0.50")],
        )

    def test_parse_full_state_preserves_filtered_and_closed(self) -> None:
        raw = (FIXTURES / "nmap_105_full_state.xml").read_bytes()
        scan = parse_nmap_xml(raw)
        ports = {p.portid: (p.state, p.reason) for p in scan.hosts[0].ports}
        self.assertEqual(ports[80], ("filtered", "no-response"))
        self.assertEqual(ports[443], ("closed", "reset"))

    def test_malformed_and_invalid_xml_rejected(self) -> None:
        with self.assertRaises(ParseError):
            parse_nmap_xml((FIXTURES / "nmap_malformed.xml").read_bytes())
        with self.assertRaises(ParseError):
            parse_nmap_xml("<wrongroot xmloutputversion='1.05'/>")
        with self.assertRaises(ParseError):
            parse_nmap_xml("<nmaprun xmloutputversion='1.03'/>")
        with self.assertRaises(ParseError):
            parse_nmap_xml("<nmaprun xmloutputversion='bad'/>")
        with self.assertRaises(ParseError):
            parse_nmap_xml(
                "<nmaprun xmloutputversion='1.05'><host><address addr='10.0.0.1' addrtype='ipv4'/>"
                "<ports><port protocol='tcp' portid='70000'/></ports></host></nmaprun>"
            )

    def test_xxe_and_entity_expansion_blocked(self) -> None:
        with self.assertRaises(UnsafeXMLError):
            parse_nmap_xml((FIXTURES / "nmap_xxe_bomb.xml").read_bytes())
        with self.assertRaises(UnsafeXMLError):
            parse_nmap_xml('<!DOCTYPE nmaprun SYSTEM "http://evil.invalid/x.dtd"><nmaprun xmloutputversion="1.05"/>')

    def test_utf16_and_bom_decoding(self) -> None:
        sample = '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE nmaprun><nmaprun xmloutputversion="1.05"/>'
        scan = parse_nmap_xml(sample.encode("utf-16"))
        self.assertEqual(scan.xml_version, "1.05")
        utf8_bom = ('<?xml version="1.0" encoding="utf-8"?><!DOCTYPE nmaprun><nmaprun xmloutputversion="1.05"/>').encode(
            "utf-8-sig"
        )
        self.assertEqual(parse_nmap_xml(utf8_bom).xml_version, "1.05")

    def test_guess_scheme_rules(self) -> None:
        self.assertEqual(guess_scheme(8443, service_name="http", tunnel="ssl"), "https")
        self.assertEqual(guess_scheme(8443, service_name="ssl/http"), "https")
        self.assertEqual(guess_scheme(80, service_name="http"), "http")
        self.assertEqual(guess_scheme(8080, service_name="http-proxy"), "http")
        self.assertEqual(guess_scheme(8080, service_name="ssl/http-alt"), "https")
        self.assertEqual(guess_scheme(9200, service_name="unknown"), "http")
        self.assertEqual(guess_scheme(8081, service_name="blackice-icecap"), "http")
        self.assertEqual(guess_scheme(9200, service_name="wap-wsp"), "http")
        self.assertEqual(guess_scheme(8500, service_name="fmtp"), "http")
        self.assertEqual(guess_scheme(10250, service_name=None), "https")
        self.assertEqual(guess_scheme(9200, service_name=None, tunnel="ssl"), "https")
        self.assertIsNone(guess_scheme(22, service_name="ssh"))
        self.assertIsNone(guess_scheme(8080, service_name="ssh"))
        self.assertIsNone(guess_scheme(25, service_name="smtp"))
        self.assertIsNone(guess_scheme(12345, service_name="unknown"))
        self.assertEqual(guess_scheme(12345, service_name="unknown", scheme_map={12345: "https"}), "https")


if __name__ == "__main__":
    unittest.main()
