"""Deterministic Markdown reporting (FR-16, NFR-6)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from netstitch.graph.repo import AssetGraph
from netstitch.graph.schema import utc_now


def _md_escape(val: object) -> str:
    if val is None:
        return "—"
    return str(val).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown_report(
    graph: AssetGraph,
    *,
    generated_at: str | None = None,
) -> str:
    """Render a deterministic Markdown report from the asset graph.

    Output is byte-identical for the same DB state and `generated_at` value.
    """
    ts = generated_at or utc_now()
    lines: list[str] = [
        "# NetStitch Engagement Report",
        "",
        f"**Generated:** {ts}",
        "",
    ]

    with graph._lock:
        scans = graph.conn.execute(
            """
            SELECT id, started_at, profile, port_spec, scope_json, exclude_json, exit_code
            FROM scan
            ORDER BY id ASC
            """
        ).fetchall()

        ports = graph.conn.execute(
            """
            SELECT h.addr, p.proto, p.portid, p.state, p.reason,
                   p.service_name, p.tunnel, p.product, p.version,
                   p.guess_scheme, p.verified
            FROM port p
            JOIN host h ON h.id = p.host_id
            ORDER BY h.addr ASC, p.proto ASC, p.portid ASC
            """
        ).fetchall()

        handoff_counts = graph.conn.execute(
            """
            SELECT state, COUNT(*) AS cnt
            FROM handoff
            GROUP BY state
            ORDER BY state ASC
            """
        ).fetchall()

        handoffs = graph.conn.execute(
            """
            SELECT url, vhost, state, error_reason
            FROM handoff
            ORDER BY url ASC, vhost ASC
            """
        ).fetchall()

        vhosts = graph.conn.execute(
            """
            SELECT h.addr, p.portid, v.name, v.source, v.is_wildcard
            FROM vhost v
            JOIN port p ON p.id = v.port_id
            JOIN host h ON h.id = p.host_id
            WHERE v.name != ''
            ORDER BY h.addr ASC, p.portid ASC, v.name ASC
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
            """
            SELECT detected_at, kind, subject
            FROM change
            ORDER BY detected_at ASC, id ASC
            """
        ).fetchall()

        endpoints = graph.conn.execute(
            """
            SELECT h.addr, p.proto, p.portid, p.product, p.version,
                   v.name AS vhost, e.method, e.path, e.status_code
            FROM endpoint e
            JOIN port p ON p.id = e.port_id
            JOIN host h ON h.id = p.host_id
            JOIN vhost v ON v.id = e.vhost_id
            ORDER BY h.addr ASC, p.portid ASC, v.name ASC, e.method ASC, e.path ASC
            """
        ).fetchall()

    # 1. Scope & scans
    lines.append("## 1. Scope Statement & Scans")
    lines.append("")
    if not scans:
        lines.append("No scans recorded.")
    else:
        lines.append("| Scan ID | Started (UTC) | Profile | Ports | Scope | Exclude | Exit |")
        lines.append("| ---: | :--- | :--- | :--- | :--- | :--- | ---: |")
        for s in scans:
            scope_str = ", ".join(json.loads(s["scope_json"])) or "—"
            excl_str = ", ".join(json.loads(s["exclude_json"])) or "—"
            lines.append(
                f"| {s['id']} | {_md_escape(s['started_at'])} | {_md_escape(s['profile'])} "
                f"| {_md_escape(s['port_spec'])} | {_md_escape(scope_str)} "
                f"| {_md_escape(excl_str)} | {_md_escape(s['exit_code'])} |"
            )
    lines.append("")

    # 2. Host & Port Inventory
    lines.append("## 2. Host & Port Inventory")
    lines.append("")
    if not ports:
        lines.append("No ports recorded.")
    else:
        lines.append(
            "| Host | Proto/Port | State (Reason) | Service (Tunnel) | Product / Version | Guess | Verified |"
        )
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for p in ports:
            state = f"{p['state']} ({p['reason']})" if p["reason"] else p["state"]
            svc = f"{p['service_name'] or '—'}" + (f" ({p['tunnel']})" if p["tunnel"] else "")
            pv = " ".join(x for x in (p["product"], p["version"]) if x) or "—"
            lines.append(
                f"| {_md_escape(p['addr'])} | {p['proto']}/{p['portid']} "
                f"| {_md_escape(state)} | {_md_escape(svc)} | {_md_escape(pv)} "
                f"| {_md_escape(p['guess_scheme'])} | {_md_escape(p['verified'])} |"
            )
    lines.append("")

    # 3. Handoff Queue Summary
    lines.append("## 3. Handoff Queue Summary")
    lines.append("")
    if not handoffs:
        lines.append("No handoffs queued.")
    else:
        summary = ", ".join(f"**{r['state']}**: {r['cnt']}" for r in handoff_counts)
        lines.append(summary)
        lines.append("")
        lines.append("| URL | Vhost | State | Error |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for h in handoffs:
            lines.append(
                f"| {_md_escape(h['url'])} | {_md_escape(h['vhost'] or '—')} "
                f"| {_md_escape(h['state'])} | {_md_escape(h['error_reason'])} |"
            )
    lines.append("")

    # 4. Vhost Map (P2)
    lines.append("## 4. Vhost Map")
    lines.append("")
    if not vhosts:
        lines.append("Not run in this engagement.")
    else:
        lines.append("| Host | Port | Vhost | Source | Wildcard |")
        lines.append("| :--- | ---: | :--- | :--- | :--- |")
        for v in vhosts:
            wc = "yes" if v["is_wildcard"] else "no"
            lines.append(
                f"| {_md_escape(v['addr'])} | {v['portid']} | {_md_escape(v['name'])} "
                f"| {_md_escape(v['source'])} | {wc} |"
            )
    lines.append("")

    # 5. Asymmetric Findings (P2)
    lines.append("## 5. Asymmetric Findings")
    lines.append("")
    if not asym:
        lines.append("Not run in this engagement.")
    else:
        lines.append("| Host | Port | Kind | Evidence |")
        lines.append("| :--- | ---: | :--- | :--- |")
        for a in asym:
            lines.append(
                f"| {_md_escape(a['addr'])} | {a['portid']} | {_md_escape(a['kind'])} "
                f"| `{_md_escape(a['evidence_json'])}` |"
            )
    lines.append("")

    # 6. Change Timeline (P2)
    lines.append("## 6. Change Timeline")
    lines.append("")
    if not changes:
        lines.append("Not run in this engagement.")
    else:
        lines.append("| Detected (UTC) | Kind | Subject |")
        lines.append("| :--- | :--- | :--- |")
        for c in changes:
            lines.append(
                f"| {_md_escape(c['detected_at'])} | {_md_escape(c['kind'])} "
                f"| {_md_escape(c['subject'])} |"
            )
    lines.append("")

    # 7. Provenance Chains (P3)
    lines.append("## 7. Provenance Chains")
    lines.append("")
    if not endpoints:
        lines.append("Not run in this engagement.")
    else:
        for e in endpoints:
            pv = " ".join(x for x in (e["product"], e["version"]) if x) or "unknown"
            vh = e["vhost"] or "(default)"
            status = f" [{e['status_code']}]" if e["status_code"] is not None else ""
            lines.append(
                f"- `{e['addr']}` → `{e['proto']}/{e['portid']}` → `{pv}` → `{vh}` → "
                f"`{e['method']} {e['path']}`{status}"
            )
    lines.append("")

    return "\n".join(lines)


def write_markdown_report(
    graph: AssetGraph,
    output_path: str | Path,
    *,
    generated_at: str | None = None,
) -> Path:
    """Write deterministic Markdown report with mode 0600 (NFR-6)."""
    content = render_markdown_report(graph, generated_at=generated_at)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    os.chmod(out, 0o600)
    return out
