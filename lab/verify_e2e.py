"""Live end-to-end verification script executed inside the isolated Docker lab (§7.2)."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from netstitch.graph import AssetGraph
from netstitch.probe import TrafficGovernor, fingerprint_port
from netstitch.scope import ScopeAllowlist

DB_PATH = Path("/out/lab.db")
MD_PATH = Path("/out/report.md")
HTML_PATH = Path("/out/report.html")

TARGETS = [
    ("172.30.0.10", 80),
    ("172.30.0.20", 8443),
    ("172.30.0.30", 9999),
    ("172.30.0.31", 8081),
    ("172.30.0.32", 8082),
]


def wait_for_services(timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    for ip, port in TARGETS:
        while True:
            try:
                with socket.create_connection((ip, port), timeout=1.0):
                    print(f"[ready] {ip}:{port}", flush=True)
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise SystemExit(f"Timed out waiting for lab service {ip}:{port}")
                time.sleep(0.5)


def run_cli(*args: str) -> str:
    cmd = ["netstitch", *args]
    print(f"[exec] {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print("STDOUT:", proc.stdout, flush=True)
        print("STDERR:", proc.stderr, file=sys.stderr, flush=True)
        raise SystemExit(f"Command failed ({proc.returncode}): {' '.join(cmd)}")
    return proc.stdout


def main() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    wait_for_services()

    # 1. Real Nmap scan across all 5 lab containers.
    scan_out = run_cli(
        "scan",
        "--db", str(DB_PATH),
        "--scope", "172.30.0.0/24",
        "--ports", "80,8081,8082,8443,9999",
        "--json",
        *[ip for ip, _ in TARGETS],
    )
    scan_data = json.loads(scan_out)
    assert scan_data["hosts_parsed"] == 5, f"Expected 5 hosts, got {scan_data}"

    # 2. Active fingerprinting (including WebSocket) + SNI vhost replay.
    probe_out = run_cli(
        "probe",
        "--db", str(DB_PATH),
        "--scope", "172.30.0.0/24",
        "--allow-host-header-on-scoped-ip",
        "--probe-ws",
        "--json",
    )
    probe_data = json.loads(probe_out)
    discovered = set(probe_data["vhosts_discovered"])
    assert {"api.lab.local", "admin.lab.local"}.issubset(discovered), (
        f"Expected api.lab.local and admin.lab.local discovered, got {discovered}"
    )

    # 3. Verify asset graph state and invariants I-1..I-3.
    with AssetGraph(DB_PATH) as graph:
        ports = {
            (str(r["addr"]), int(r["portid"])): dict(r)
            for r in graph.conn.execute(
                """
                SELECT h.addr, p.portid, p.state, p.guess_scheme, p.verified
                FROM port p JOIN host h ON h.id = p.host_id
                """
            ).fetchall()
        }
        print("[ports]", json.dumps({f"{k[0]}:{k[1]}": v["verified"] for k, v in sorted(ports.items())}), flush=True)

        assert ports[("172.30.0.10", 80)]["verified"] == "http", ports[("172.30.0.10", 80)]
        assert ports[("172.30.0.20", 8443)]["verified"] == "h2", ports[("172.30.0.20", 8443)]
        assert ports[("172.30.0.31", 8081)]["verified"] == "ws", ports[("172.30.0.31", 8081)]

        # Verify ssl-cert SAN salvage flagged wildcard correctly.
        sans = {
            (str(r["name"]), int(r["is_wildcard"]))
            for r in graph.conn.execute("SELECT name, is_wildcard FROM vhost WHERE source='san'").fetchall()
        }
        print("[sans]", sorted(sans), flush=True)
        assert ("api.lab.local", 0) in sans, sans
        assert ("admin.lab.local", 0) in sans, sans
        assert ("*.dev.lab.local", 1) in sans, sans

        # Direct fingerprint checks for decoy TCP echo and cleartext h2c.
        scope = ScopeAllowlist(["172.30.0.0/24"])
        gov = TrafficGovernor(max_concurrency=4, per_host_delay_ms=0)
        tcp_res = fingerprint_port("172.30.0.30", 9999, scope=scope, graph=graph, governor=gov, timeout=2.0)
        h2c_res = fingerprint_port("172.30.0.32", 8082, scope=scope, graph=graph, governor=gov, timeout=2.0)
        assert tcp_res.verified == "non-http", tcp_res
        assert h2c_res.verified == "h2c", h2c_res
        print("[direct]", {"decoy-tcp": tcp_res.verified, "h2c-server": h2c_res.verified}, flush=True)

        # Invariants I-1, I-2, I-3.
        assert graph.conn.execute(
            "SELECT COUNT(*) FROM handoff WHERE port_id NOT IN (SELECT id FROM port)"
        ).fetchone()[0] == 0
        assert graph.conn.execute(
            "SELECT COUNT(*) FROM endpoint WHERE port_id NOT IN (SELECT id FROM port) "
            "OR vhost_id NOT IN (SELECT id FROM vhost)"
        ).fetchone()[0] == 0
        assert graph.row_counts()["scope_check"] >= 5

    # 4. Deterministic Markdown + HTML reports and provenance check.
    run_cli("report", "--db", str(DB_PATH), "--format", "markdown", "--out", str(MD_PATH))
    run_cli("report", "--db", str(DB_PATH), "--format", "html", "--out", str(HTML_PATH))
    md_text = MD_PATH.read_text(encoding="utf-8")
    html_text = HTML_PATH.read_text(encoding="utf-8")
    assert "api.lab.local" in md_text and "admin.lab.local" in md_text
    assert "api.lab.local" in html_text and "admin.lab.local" in html_text

    prov_data = json.loads(run_cli("provenance", "--db", str(DB_PATH), "--json"))
    assert len(prov_data["items"]) >= 2, prov_data

    # 5. Re-run scan (idempotency) + diff produces zero duplicate changes.
    run_cli(
        "scan",
        "--db", str(DB_PATH),
        "--scope", "172.30.0.0/24",
        "--ports", "80,8081,8082,8443,9999",
        "--json",
        *[ip for ip, _ in TARGETS],
    )
    diff_data = json.loads(run_cli("diff", "--db", str(DB_PATH), "--before", "1", "--after", "2", "--json"))
    print("[diff]", diff_data["events"], flush=True)
    assert all(e["kind"] != "gone_port" for e in diff_data["events"]), diff_data

    print("E2E LAB VERIFICATION PASSED!", flush=True)


if __name__ == "__main__":
    main()
