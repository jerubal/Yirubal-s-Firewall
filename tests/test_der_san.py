"""Tests for optional DER X.509 SAN extraction (FR-10)."""

from __future__ import annotations

import datetime
import importlib.util
import ipaddress
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.probe import extract_sans_from_der

_HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


class TestDerSanExtractor(unittest.TestCase):
    def test_invalid_der_returns_empty_tuple(self) -> None:
        self.assertEqual(extract_sans_from_der(b"not-a-valid-cert"), ())

    @unittest.skipUnless(_HAS_CRYPTOGRAPHY, "optional cryptography package not installed")
    def test_extracts_dns_wildcard_ip_sans_and_cn_fallback(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge.lab.local")])
        now = datetime.datetime.now(datetime.timezone.utc)

        cert_with_san = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("api.lab.local"),
                        x509.DNSName("*.dev.lab.local"),
                        x509.IPAddress(ipaddress.IPv4Address("172.30.0.20")),
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        der_san = cert_with_san.public_bytes(serialization.Encoding.DER)
        self.assertEqual(
            [(s.kind, s.value, s.is_wildcard) for s in extract_sans_from_der(der_san)],
            [
                ("dns", "api.lab.local", False),
                ("dns", "*.dev.lab.local", True),
                ("ip", "172.30.0.20", False),
            ],
        )

        cert_cn_only = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CN-Only.Lab.Local")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CN-Only.Lab.Local")]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .sign(key, hashes.SHA256())
        )
        der_cn = cert_cn_only.public_bytes(serialization.Encoding.DER)
        self.assertEqual(
            [(s.kind, s.value, s.is_wildcard) for s in extract_sans_from_der(der_cn)],
            [("cn", "cn-only.lab.local", False)],
        )


if __name__ == "__main__":
    unittest.main()
