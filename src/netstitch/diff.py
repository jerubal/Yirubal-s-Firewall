"""Scan-scope-aware diff engine with snapshot deduplication (FR-14)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from netstitch.graph.repo import AssetGraph
from netstitch.scope import ScopeAllowlist

_WINDOW_RE = re.compile(r"^(\d+)([smhd])$", re.IGNORECASE)
_TOP_RE = re.compile(r"^top-(\d+)$", re.IGNORECASE)


def _port_spec_covers(after_spec: str, before_spec: str, portid: int) -> bool:
    """Return True if after_spec definitively scanned `portid`."""
    a = after_spec.strip().lower()
    b = before_spec.strip().lower()
    if a == "all":
        return True
    if a == b:
        return True
    top_a = _TOP_RE.match(a)
    top_b = _TOP_RE.match(b)
    if top_a and top_b and int(top_a.group(1)) >= int(top_b.group(1)):
        return True
    if top_a:
        return False

    for token in a.split(","):
        t = token.strip()
        if not t:
            continue
        if "-" in t:
            parts = t.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                if int(parts[0]) <= portid <= int(parts[1]):
                    return True
        elif t.isdigit() and int(t) == portid:
            return True
    return False


def _parse_since(since: str, *, now: datetime | None = None) -> str:
    s = since.strip()
    match = _WINDOW_RE.match(s)
    if match:
        amount = int(match.group(1))
        unit = match.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        base = now if now is not None else datetime.now(timezone.utc)
        cutoff = base - timedelta(seconds=amount * mult)
        return cutoff.isoformat(timespec="microseconds").replace("+00:00", "Z")
    # Accept raw ISO-8601 UTC timestamp.
    return s


def diff_scans(
    graph: AssetGraph,
    scan_id_before: int,
    scan_id_after: int,
) -> list[dict[str, Any]]:
    """Diff two scans with scan-scope and port-spec awareness (FR-14)."""
    with graph._lock:
        before_scan = graph.conn.execute("SELECT * FROM scan WHERE id = ?", (scan_id_before,)).fetchone()
        after_scan = graph.conn.execute("SELECT * FROM scan WHERE id = ?", (scan_id_after,)).fetchone()
        if before_scan is None or after_scan is None:
            raise ValueError(f"Unknown scan ID in diff: {scan_id_before}, {scan_id_after}")

        hosts_before = {
            str(r["addr"]): int(r["host_id"])
            for r in graph.conn.execute(
                """
                SELECT DISTINCT h.addr, sh.host_id
                FROM scan_host sh JOIN host h ON h.id = sh.host_id
                WHERE sh.scan_id = ?
                """,
                (scan_id_before,),
            ).fetchall()
        }
        hosts_after = {
            str(r["addr"]): int(r["host_id"])
            for r in graph.conn.execute(
                """
                SELECT DISTINCT h.addr, sh.host_id
                FROM scan_host sh JOIN host h ON h.id = sh.host_id
                WHERE sh.scan_id = ?
                """,
                (scan_id_after,),
            ).fetchall()
        }

        ports_before = {
            (str(r["addr"]), str(r["proto"]), int(r["portid"])): dict(r)
            for r in graph.conn.execute(
                """
                SELECT h.addr, p.proto, p.portid, sp.state, sp.service_name, sp.version
                FROM scan_port sp
                JOIN port p ON p.id = sp.port_id
                JOIN host h ON h.id = p.host_id
                WHERE sp.scan_id = ?
                """,
                (scan_id_before,),
            ).fetchall()
        }
        ports_after = {
            (str(r["addr"]), str(r["proto"]), int(r["portid"])): dict(r)
            for r in graph.conn.execute(
                """
                SELECT h.addr, p.proto, p.portid, sp.state, sp.service_name, sp.version
                FROM scan_port sp
                JOIN port p ON p.id = sp.port_id
                JOIN host h ON h.id = p.host_id
                WHERE sp.scan_id = ?
                """,
                (scan_id_after,),
            ).fetchall()
        }

    after_scope = ScopeAllowlist(
        json.loads(after_scan["scope_json"]),
        json.loads(after_scan["exclude_json"]),
    )
    after_port_spec = str(after_scan["port_spec"])
    before_port_spec = str(before_scan["port_spec"])

    emitted: list[dict[str, Any]] = []

    def _emit(kind: str, subject: str, detail: dict[str, Any] | None = None) -> None:
        key = f"diff:{scan_id_before}:{scan_id_after}:{kind}:{subject}"
        inserted = graph.record_change(
            key,
            kind,
            subject,
            scan_id=scan_id_after,
            detail=detail,
        )
        emitted.append({"kind": kind, "subject": subject, "detail": detail, "inserted": inserted})

    # Hosts added / removed (gone_host only if covered by after_scope).
    for addr in sorted(set(hosts_after) - set(hosts_before)):
        _emit("new_host", addr)
    for addr in sorted(set(hosts_before) - set(hosts_after)):
        if after_scope.check_target(addr).allowed:
            _emit("gone_host", addr)

    # Ports added / changed / removed (gone_port strictly scope- and port-spec-aware).
    for key in sorted(set(ports_after) - set(ports_before)):
        addr, proto, portid = key
        row = ports_after[key]
        _emit(
            "new_port",
            f"{addr}:{portid}/{proto}",
            {"state": row["state"], "service": row["service_name"], "version": row["version"]},
        )

    for key in sorted(set(ports_before) & set(ports_after)):
        addr, proto, portid = key
        old_state = str(ports_before[key]["state"])
        new_state = str(ports_after[key]["state"])
        if old_state == "open" and new_state in ("closed", "filtered"):
            _emit(
                "gone_port",
                f"{addr}:{portid}/{proto}",
                {
                    "prior_state": old_state,
                    "new_state": new_state,
                    "prior_version": ports_before[key]["version"],
                },
            )
        elif old_state in ("closed", "filtered") and new_state == "open":
            _emit(
                "new_port",
                f"{addr}:{portid}/{proto}",
                {
                    "prior_state": old_state,
                    "state": new_state,
                    "service": ports_after[key]["service_name"],
                    "version": ports_after[key]["version"],
                },
            )
        old_v = ports_before[key]["version"] or ""
        new_v = ports_after[key]["version"] or ""
        if old_v != new_v:
            _emit(
                "service_version_changed",
                f"{addr}:{portid}/{proto}",
                {"old_version": old_v or None, "new_version": new_v or None},
            )

    for key in sorted(set(ports_before) - set(ports_after)):
        addr, proto, portid = key
        if not after_scope.check_target(addr).allowed:
            continue
        if not _port_spec_covers(after_port_spec, before_port_spec, portid):
            continue
        row = ports_before[key]
        _emit(
            "gone_port",
            f"{addr}:{portid}/{proto}",
            {"prior_state": row["state"], "prior_version": row["version"]},
        )

    return emitted


def query_changes(
    graph: AssetGraph,
    *,
    since: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Query recorded change events optionally filtered by relative window or UTC timestamp."""
    with graph._lock:
        if since:
            cutoff = _parse_since(since, now=now)
            rows = graph.conn.execute(
                """
                SELECT id, scan_id, kind, subject, detail_json, detected_at
                FROM change
                WHERE detected_at >= ?
                ORDER BY detected_at ASC, id ASC
                """,
                (cutoff,),
            ).fetchall()
        else:
            rows = graph.conn.execute(
                """
                SELECT id, scan_id, kind, subject, detail_json, detected_at
                FROM change
                ORDER BY detected_at ASC, id ASC
                """
            ).fetchall()
    return [dict(r) for r in rows]
