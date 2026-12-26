"""Full provenance chain resolution across the asset graph (FR-13)."""

from __future__ import annotations

from typing import Any

from netstitch.graph.repo import AssetGraph


def _row_to_provenance(row: Any) -> dict[str, Any]:
    product = row["product"]
    version = row["version"]
    service_desc = " ".join(x for x in (product, version) if x) or (row["service_name"] or "unknown")
    vhost_display = row["vhost"] or "(default)"
    chain = [
        {"type": "host", "value": row["addr"]},
        {"type": "port", "value": f"{row['proto']}/{row['portid']}"},
        {"type": "service", "product": product, "version": version, "value": service_desc},
        {"type": "vhost", "value": vhost_display, "source": row["vhost_source"]},
        {"type": "endpoint", "value": f"{row['method']} {row['path']}", "status_code": row["status_code"]},
    ]
    chain_str = (
        f"{row['addr']} -> {row['proto']}/{row['portid']} -> {service_desc} -> "
        f"{vhost_display} -> {row['method']} {row['path']}"
    )
    return {
        "endpoint_id": int(row["endpoint_id"]),
        "host": row["addr"],
        "proto": row["proto"],
        "portid": int(row["portid"]),
        "service_name": row["service_name"],
        "product": product,
        "version": version,
        "vhost": row["vhost"],
        "vhost_source": row["vhost_source"],
        "method": row["method"],
        "path": row["path"],
        "status_code": row["status_code"],
        "digest": row["digest"],
        "chain": chain,
        "chain_str": chain_str,
    }


def get_endpoint_provenance(graph: AssetGraph, endpoint_id: int) -> dict[str, Any] | None:
    """Resolve full provenance chain for a single endpoint ID."""
    with graph._lock:
        row = graph.conn.execute(
            """
            SELECT e.id AS endpoint_id, h.addr, p.proto, p.portid,
                   p.service_name, p.product, p.version,
                   v.name AS vhost, v.source AS vhost_source,
                   e.method, e.path, e.status_code, e.digest
            FROM endpoint e
            JOIN port p ON p.id = e.port_id
            JOIN host h ON h.id = p.host_id
            JOIN vhost v ON v.id = e.vhost_id
            WHERE e.id = ?
            """,
            (int(endpoint_id),),
        ).fetchone()
    return _row_to_provenance(row) if row is not None else None


def list_provenance(graph: AssetGraph) -> list[dict[str, Any]]:
    """Return deterministically ordered provenance chains for all endpoints."""
    with graph._lock:
        rows = graph.conn.execute(
            """
            SELECT e.id AS endpoint_id, h.addr, p.proto, p.portid,
                   p.service_name, p.product, p.version,
                   v.name AS vhost, v.source AS vhost_source,
                   e.method, e.path, e.status_code, e.digest
            FROM endpoint e
            JOIN port p ON p.id = e.port_id
            JOIN host h ON h.id = p.host_id
            JOIN vhost v ON v.id = e.vhost_id
            ORDER BY h.addr ASC, p.portid ASC, v.name ASC, e.method ASC, e.path ASC
            """
        ).fetchall()
    return [_row_to_provenance(r) for r in rows]
