"""Optional self-contained, XSS-safe HTML report renderer (FR-16, P3)."""

from __future__ import annotations

import html
import json
import os
from pathlib import Path

from netstitch.graph.repo import AssetGraph
from netstitch.graph.schema import utc_now
from netstitch.provenance import list_provenance


def _esc(value: object) -> str:
    return html.escape("—" if value is None else str(value), quote=True)


def render_html_report(
    graph: AssetGraph,
    *,
    generated_at: str | None = None,
) -> str:
    """Render a deterministic, zero-external-asset HTML report (XSS-escaped)."""
    ts = generated_at or utc_now()
    with graph._lock:
        scans = graph.conn.execute(
            "SELECT id, started_at, profile, port_spec, scope_json, exclude_json, exit_code FROM scan ORDER BY id ASC"
        ).fetchall()
        ports = graph.conn.execute(
            """
            SELECT h.addr, p.proto, p.portid, p.state, p.reason,
                   p.service_name, p.tunnel, p.product, p.version, p.guess_scheme, p.verified
            FROM port p JOIN host h ON h.id = p.host_id
            ORDER BY h.addr ASC, p.proto ASC, p.portid ASC
            """
        ).fetchall()
        asym = graph.conn.execute(
            """
            SELECT h.addr, p.portid, a.kind, a.evidence_json
            FROM asymmetric_finding a
            JOIN port p ON p.id = a.port_id
            JOIN host h ON h.id = a.host_id
            ORDER BY h.addr ASC, p.portid ASC, a.kind ASC, a.evidence_json ASC
            """
        ).fetchall()
        changes = graph.conn.execute(
            "SELECT detected_at, kind, subject FROM change ORDER BY detected_at ASC, id ASC"
        ).fetchall()
    provenance = list_provenance(graph)

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        "<title>NetStitch Engagement Report</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#111;background:#fafafa}",
        "h1,h2{color:#0f2b46}table{border-collapse:collapse;width:100%;margin-bottom:1.5rem;background:#fff}",
        "th,td{border:1px solid #d5dbe2;padding:6px 10px;text-align:left;font-size:0.9rem}",
        "th{background:#eef3f7}code{background:#eef3f7;padding:1px 4px;border-radius:3px}",
        ".meta{color:#4a5568;font-size:0.9rem;margin-bottom:1.5rem}",
        "</style></head><body>",
        "<h1>NetStitch Engagement Report</h1>",
        f'<p class="meta"><strong>Generated:</strong> {_esc(ts)}</p>',
        "<h2>1. Scope Statement &amp; Scans</h2>",
    ]

    if not scans:
        parts.append("<p>No scans recorded.</p>")
    else:
        parts.append("<table><thead><tr><th>ID</th><th>Started</th><th>Profile</th><th>Ports</th><th>Scope</th><th>Exclude</th><th>Exit</th></tr></thead><tbody>")
        for s in scans:
            scope_str = ", ".join(json.loads(s["scope_json"])) or "—"
            excl_str = ", ".join(json.loads(s["exclude_json"])) or "—"
            parts.append(
                f"<tr><td>{s['id']}</td><td>{_esc(s['started_at'])}</td><td>{_esc(s['profile'])}</td>"
                f"<td>{_esc(s['port_spec'])}</td><td>{_esc(scope_str)}</td><td>{_esc(excl_str)}</td>"
                f"<td>{_esc(s['exit_code'])}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>2. Host &amp; Port Inventory</h2>")
    if not ports:
        parts.append("<p>No ports recorded.</p>")
    else:
        parts.append("<table><thead><tr><th>Host</th><th>Port</th><th>State</th><th>Service</th><th>Product / Version</th><th>Guess</th><th>Verified</th></tr></thead><tbody>")
        for p in ports:
            state = f"{p['state']} ({p['reason']})" if p["reason"] else p["state"]
            svc = f"{p['service_name'] or '—'}" + (f" ({p['tunnel']})" if p["tunnel"] else "")
            pv = " ".join(x for x in (p["product"], p["version"]) if x) or "—"
            parts.append(
                f"<tr><td>{_esc(p['addr'])}</td><td>{_esc(p['proto'])}/{p['portid']}</td>"
                f"<td>{_esc(state)}</td><td>{_esc(svc)}</td><td>{_esc(pv)}</td>"
                f"<td>{_esc(p['guess_scheme'])}</td><td>{_esc(p['verified'])}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>3. Asymmetric Findings</h2>")
    if not asym:
        parts.append("<p>Not run in this engagement.</p>")
    else:
        parts.append("<table><thead><tr><th>Host</th><th>Port</th><th>Kind</th><th>Evidence</th></tr></thead><tbody>")
        for a in asym:
            parts.append(
                f"<tr><td>{_esc(a['addr'])}</td><td>{a['portid']}</td><td>{_esc(a['kind'])}</td>"
                f"<td><code>{_esc(a['evidence_json'])}</code></td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>4. Change Timeline</h2>")
    if not changes:
        parts.append("<p>Not run in this engagement.</p>")
    else:
        parts.append("<table><thead><tr><th>Detected (UTC)</th><th>Kind</th><th>Subject</th></tr></thead><tbody>")
        for c in changes:
            parts.append(
                f"<tr><td>{_esc(c['detected_at'])}</td><td>{_esc(c['kind'])}</td><td>{_esc(c['subject'])}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>5. Provenance Chains</h2>")
    if not provenance:
        parts.append("<p>Not run in this engagement.</p>")
    else:
        parts.append("<ul>")
        for entry in provenance:
            parts.append(f"<li><code>{_esc(entry['chain_str'])}</code></li>")
        parts.append("</ul>")

    parts.append("</body></html>\n")
    return "\n".join(parts)


def write_html_report(
    graph: AssetGraph,
    output_path: str | Path,
    *,
    generated_at: str | None = None,
) -> Path:
    content = render_html_report(graph, generated_at=generated_at)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    os.chmod(out, 0o600)
    return out
