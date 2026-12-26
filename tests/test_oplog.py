"""Unit tests for the redacted append-only JSONL operator log (FR-19, NFR-6, I-4)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netstitch.oplog import OperatorLog, redact_string, redact_value


class TestOperatorLog(unittest.TestCase):
    def test_redacts_secrets_keys_and_patterns(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        literal = "super-secret-bridge-token-987654"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "ops.oplog.jsonl"
            log = OperatorLog(log_path, extra_secrets=[literal])
            log.append(
                f"bridge_started token={literal}",
                authorization=f"Bearer {jwt}",
                headers={"Cookie": "session=abc123", "User-Agent": "NetStitch"},
                notes=[
                    f"Authorization: Bearer {jwt}",
                    "Cookie: sid=xyz789",
                    f"raw jwt {jwt}",
                    f"token literal {literal}",
                ],
                argv=["nmap", "-Pn", "10.0.0.10"],
            )

            raw_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn(jwt, raw_text)
            self.assertNotIn(literal, raw_text)
            self.assertNotIn("session=abc123", raw_text)
            self.assertNotIn("sid=xyz789", raw_text)

            entries = log.read_all()
            self.assertEqual(len(entries), 1)
            entry = entries[0]
            self.assertTrue(entry["ts"].endswith("Z"))
            self.assertEqual(entry["authorization"], "[REDACTED]")
            self.assertEqual(entry["headers"]["Cookie"], "[REDACTED]")
            self.assertEqual(entry["headers"]["User-Agent"], "NetStitch")
            self.assertEqual(entry["argv"], ["nmap", "-Pn", "10.0.0.10"])

    def test_redact_helpers_and_dynamic_secret_addition(self) -> None:
        self.assertEqual(redact_string("Bearer abc.def.ghi"), "Bearer [REDACTED]")
        self.assertEqual(
            redact_value({"nested": [{"api_key": "k1", "ok": 42}]}),
            {"nested": [{"api_key": "[REDACTED]", "ok": 42}]},
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "ops2.jsonl"
            log = OperatorLog(log_path)
            log.add_secret("dyn_tok_XYZ")
            log.append("call", info="used dyn_tok_XYZ")
            self.assertNotIn("dyn_tok_XYZ", log_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
