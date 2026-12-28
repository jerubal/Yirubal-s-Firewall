"""SARIF 2.1.0 export for CI/CD and defect trackers (v0.2.0)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from netstitch import __version__
from netstitch.graph.repo import AssetGraph
from netstitch.provenance import list_provenance

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_RULES: list[dict[str, Any]] = [
    {
        "id": "NS-ASYM-FILTERED",
        "name": "AsymmetricFilteredPort",
        "shortDescription": {"text": "Nmap reported port filtered, but active probe received an application response."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "NS-ASYM-OPEN-DROP",
        "name": "AsymmetricOpenDrop",
        "shortDescription": {"text": "Nmap reported port open, but application-layer probing was refused/reset/timed out."},
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "NS-ASYM-REASON-DIFF",
        "name": "AsymmetricFilteredReasonDiff",
        "shortDescription": {"text": "Filtered reason differed across two scan passes or vantage points."},
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "NS-OUT-OF-SCOPE",
        "name": "OutOfScopeTargetObserved",
        "shortDescription": {"text": "Out-of-scope or excluded target was observed and blocked by C1 allowlist."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "NS-WEB-SURFACE",
        "name": "DiscoveredWebEndpoint",
        "shortDescription": {"text": "Web endpoint discovered with full network-to-application provenance."},
        "defaultConfiguration": {"level": "note"},
    },
]


def _fingerprint(rule_id: str, uri: str) -> str:
    return hashlib.sha256(f"{rule_id}:{uri}".encode("utf-8")).hexdigest()[:32]


def _format_uri(addr: str, portid: int, vhost: str = "", path: str = "") -> str:
    host = vhost or (f"[{addr}]" if ":" in addr else addr)
    if path:
        return f"service://{host}:{portid}{path}"
    return f"service://{host}:{portid}"


def build_sarif_dict(graph: AssetGraph) -> dict[str, Any]:
    """Build a deterministic, secret-free SARIF 2.1.0 dictionary from the asset graph."""
    with graph._lock:
        asym_rows = graph.conn.execute(
            """
            SELECT h.addr, p.portid, a.kind, a.evidence_json
            FROM asymmetric_finding a
            JOIN port p ON p.id = a.port_id
            JOIN host h ON h.id = a.host_id
            ORDER BY h.addr ASC, p.portid ASC, a.kind ASC, a.evidence_json ASC
            """
        ).fetchall()

        oos_rows = graph.conn.execute(
            """
            SELECT subject, detail_json
            FROM change
            WHERE kind = 'out_of_scope_seen'
            ORDER BY subject ASC, id ASC
            """
        ).fetchall()

    provenance_rows = list_provenance(graph)
    results: list[dict[str, Any]] = []

    kind_to_rule = {
        "ASYM_FILTERED": ("NS-ASYM-FILTERED", "warning"),
        "ASYM_OPEN_DROP": ("NS-ASYM-OPEN-DROP", "note"),
        "ASYM_REASON_DIFF": ("NS-ASYM-REASON-DIFF", "note"),
    }

    for row in asym_rows:
        rule_id, level = kind_to_rule[str(row["kind"])]
        uri = _format_uri(str(row["addr"]), int(row["portid"]))
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{row['kind']} on {row['addr']}:{row['portid']} — {row['evidence_json']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "partialFingerprints": {"netstitchId": _fingerprint(rule_id, f"{uri}:{row['evidence_json']}")},
            }
        )

    seen_oos: set[str] = set()
    for row in oos_rows:
        subject = str(row["subject"])
        if subject in seen_oos:
            continue
        seen_oos.add(subject)
        uri = f"scope://{subject}"
        results.append(
            {
                "ruleId": "NS-OUT-OF-SCOPE",
                "level": "warning",
                "message": {"text": f"Blocked out-of-scope target: {subject}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "partialFingerprints": {"netstitchId": _fingerprint("NS-OUT-OF-SCOPE", uri)},
            }
        )

    for entry in provenance_rows:
        uri = _format_uri(str(entry["host"]), int(entry["portid"]), str(entry["vhost"]), str(entry["path"]))
        results.append(
            {
                "ruleId": "NS-WEB-SURFACE",
                "level": "note",
                "message": {"text": f"Web endpoint: {entry['chain_str']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "partialFingerprints": {"netstitchId": _fingerprint("NS-WEB-SURFACE", f"{entry['method']}:{uri}")},
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NetStitch",
                        "version": __version__,
                        "informationUri": "https://github.com/jerubal/Yirubal-s-Firewall",
                        "rules": _RULES,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_report(graph: AssetGraph) -> str:
    """Serialize deterministic SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(graph), indent=2, sort_keys=True) + "\n"


def write_sarif_report(graph: AssetGraph, output_path: str | Path) -> Path:
    """Write SARIF 2.1.0 report with mode 0600 (NFR-6)."""
    content = render_sarif_report(graph)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    os.chmod(out, 0o600)
    return out
