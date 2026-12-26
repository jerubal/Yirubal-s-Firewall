"""Asymmetric-state detection across Nmap observations and app probes (FR-11)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netstitch.graph.repo import AssetGraph
from netstitch.nmap.scheme import DEFAULT_PORT_SCHEME_MAP
from netstitch.probe.fingerprint import WEB_SCHEMES, FingerprintResult


def select_filtered_candidates(
    graph: AssetGraph,
    *,
    explicit_ports: Sequence[int] | None = None,
    scheme_map: Mapping[int, str] | None = None,
) -> list[dict[str, Any]]:
    """Return bounded filtered-port candidates for FR-11 active re-probing.

    By default (§10 Decision #5), probes only filtered ports present in the
    curated web-port map — never blindly probing all 1,000+ filtered ports.
    """
    allowed_ports = (
        frozenset(int(p) for p in explicit_ports)
        if explicit_ports is not None
        else frozenset((scheme_map or DEFAULT_PORT_SCHEME_MAP).keys())
    )
    if not allowed_ports:
        return []

    with graph._lock:
        rows = graph.conn.execute(
            """
            SELECT p.id AS port_id, p.host_id, h.addr, p.proto, p.portid,
                   p.state, p.reason, p.guess_scheme
            FROM port p
            JOIN host h ON h.id = p.host_id
            WHERE p.state = 'filtered'
            ORDER BY h.addr ASC, p.portid ASC
            """
        ).fetchall()

    return [dict(r) for r in rows if int(r["portid"]) in allowed_ports]


def detect_asymmetry_for_probe(
    graph: AssetGraph,
    host_id: int,
    port_id: int,
    *,
    addr: str,
    portid: int,
    nmap_state: str,
    nmap_reason: str | None,
    probe_result: FingerprintResult,
) -> str | None:
    """Compare Nmap port state against active probe outcome and record findings."""
    if probe_result.denied_by_scope:
        return None

    # (a) Nmap filtered, yet valid HTTP/TLS/h2/ws application response observed.
    if nmap_state == "filtered" and probe_result.verified in WEB_SCHEMES:
        evidence = {
            "nmap_state": nmap_state,
            "nmap_reason": nmap_reason or "",
            "probe_verified": probe_result.verified,
            "probe_status": probe_result.status_code,
            "probe_method": probe_result.method_used or "",
        }
        inserted = graph.record_asymmetric_finding(host_id, port_id, "ASYM_FILTERED", evidence)
        if inserted:
            graph.record_change(
                f"asym:ASYM_FILTERED:{addr}:{portid}:{probe_result.verified}",
                "asymmetric_finding",
                f"ASYM_FILTERED {addr}:{portid}",
                detail=evidence,
            )
        return "ASYM_FILTERED"

    # (b) Nmap open, yet application-layer probe consistently refused/reset/timed out.
    if (
        nmap_state == "open"
        and probe_result.verified == "unknown"
        and probe_result.connection_error is not None
    ):
        evidence = {
            "nmap_state": nmap_state,
            "nmap_reason": nmap_reason or "",
            "probe_verified": probe_result.verified,
            "probe_error": probe_result.connection_error,
        }
        inserted = graph.record_asymmetric_finding(host_id, port_id, "ASYM_OPEN_DROP", evidence)
        if inserted:
            graph.record_change(
                f"asym:ASYM_OPEN_DROP:{addr}:{portid}:{probe_result.connection_error}",
                "asymmetric_finding",
                f"ASYM_OPEN_DROP {addr}:{portid}",
                detail=evidence,
            )
        return "ASYM_OPEN_DROP"

    return None


def detect_reason_diffs(
    graph: AssetGraph,
    scan_id_a: int,
    scan_id_b: int,
) -> list[dict[str, Any]]:
    """Detect (c) ASYM_REASON_DIFF across two scan passes/vantage points."""
    with graph._lock:
        rows = graph.conn.execute(
            """
            SELECT p.id AS port_id, p.host_id, h.addr, p.portid,
                   a.state AS state_a, a.reason AS reason_a,
                   b.state AS state_b, b.reason AS reason_b
            FROM scan_port a
            JOIN scan_port b ON b.port_id = a.port_id
            JOIN port p ON p.id = a.port_id
            JOIN host h ON h.id = p.host_id
            WHERE a.scan_id = ? AND b.scan_id = ?
              AND (a.state = 'filtered' OR b.state = 'filtered')
              AND COALESCE(a.reason, '') != COALESCE(b.reason, '')
            ORDER BY h.addr ASC, p.portid ASC
            """,
            (scan_id_a, scan_id_b),
        ).fetchall()

    findings: list[dict[str, Any]] = []
    for r in rows:
        evidence = {
            "scan_a": scan_id_a,
            "state_a": r["state_a"],
            "reason_a": r["reason_a"] or "",
            "scan_b": scan_id_b,
            "state_b": r["state_b"],
            "reason_b": r["reason_b"] or "",
        }
        inserted = graph.record_asymmetric_finding(
            int(r["host_id"]),
            int(r["port_id"]),
            "ASYM_REASON_DIFF",
            evidence,
        )
        if inserted:
            graph.record_change(
                f"asym:ASYM_REASON_DIFF:{scan_id_a}:{scan_id_b}:{r['addr']}:{r['portid']}",
                "asymmetric_finding",
                f"ASYM_REASON_DIFF {r['addr']}:{r['portid']}",
                detail=evidence,
            )
        findings.append({"addr": r["addr"], "portid": int(r["portid"]), **evidence})
    return findings
