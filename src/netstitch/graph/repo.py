"""Single-writer SQLite repository for the NetStitch asset graph."""

from __future__ import annotations

import ipaddress
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from netstitch.models import ParsedScan, ScopeDecision
from netstitch.nmap.scheme import guess_scheme

from .schema import (
    apply_migrations,
    canonical_json,
    enforce_private_permissions,
    utc_now,
)


def _format_host_for_url(addr: str) -> str:
    """Wrap IPv6 literals in brackets for valid URLs."""
    try:
        ip = ipaddress.ip_address(addr)
        if isinstance(ip, ipaddress.IPv6Address):
            return f"[{ip}]"
    except ValueError:
        pass
    return addr


def _utc_plus(seconds: int, base: datetime | None = None) -> str:
    start = base if base is not None else datetime.now(timezone.utc)
    return (start + timedelta(seconds=seconds)).isoformat(timespec="microseconds").replace("+00:00", "Z")


class AssetGraph:
    """Single-writer repository managing the per-engagement SQLite DB."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None lets us manage explicit BEGIN IMMEDIATE transactions cleanly.
        # _lock serializes all writes/reads when shared with the threaded bridge server.
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,
            timeout=5.0,
            check_same_thread=False,
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        if self.db_path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.schema_version = apply_migrations(self.conn)
        enforce_private_permissions(self.db_path)

    def close(self) -> None:
        with self._lock:
            enforce_private_permissions(self.db_path)
            self.conn.close()

    def __enter__(self) -> AssetGraph:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute a block inside an atomic, thread-safe BEGIN IMMEDIATE transaction."""
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")
                enforce_private_permissions(self.db_path)

    # ------------------------------------------------------------------
    # Scans
    # ------------------------------------------------------------------

    def create_scan(
        self,
        *,
        profile: str,
        port_spec: str,
        scope: Sequence[str],
        exclude: Sequence[str] = (),
        argv: Sequence[str] = (),
        started_at: str | None = None,
    ) -> int:
        ts = started_at or utc_now()
        with self.transaction():
            cur = self.conn.execute(
                """
                INSERT INTO scan (
                    started_at, profile, port_spec, scope_json, exclude_json, argv_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    profile,
                    port_spec,
                    canonical_json(list(scope)),
                    canonical_json(list(exclude)),
                    canonical_json(list(argv)),
                ),
            )
            return int(cur.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        *,
        exit_code: int,
        stderr_tail: str | None = None,
        finished_at: str | None = None,
    ) -> None:
        ts = finished_at or utc_now()
        with self.transaction():
            self.conn.execute(
                """
                UPDATE scan
                SET finished_at = ?, exit_code = ?, stderr_tail = ?
                WHERE id = ?
                """,
                (ts, exit_code, stderr_tail, scan_id),
            )

    # ------------------------------------------------------------------
    # Core entities (idempotent natural-key upserts)
    # ------------------------------------------------------------------

    def _upsert_host(
        self,
        addr: str,
        *,
        mac: str | None = None,
        vendor: str | None = None,
        ostype: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        ts = seen_at or utc_now()
        row = self.conn.execute(
            """
            INSERT INTO host (addr, mac, vendor, ostype, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(addr) DO UPDATE SET
                mac       = COALESCE(excluded.mac, host.mac),
                vendor    = COALESCE(excluded.vendor, host.vendor),
                ostype    = COALESCE(excluded.ostype, host.ostype),
                last_seen = excluded.last_seen
            RETURNING id
            """,
            (addr, mac, vendor, ostype, ts, ts),
        ).fetchone()
        return int(row["id"])

    def upsert_host(
        self,
        addr: str,
        *,
        mac: str | None = None,
        vendor: str | None = None,
        ostype: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        with self.transaction():
            return self._upsert_host(
                addr, mac=mac, vendor=vendor, ostype=ostype, seen_at=seen_at
            )

    def _upsert_port(
        self,
        host_id: int,
        proto: str,
        portid: int,
        state: str,
        *,
        reason: str | None = None,
        service_name: str | None = None,
        tunnel: str | None = None,
        product: str | None = None,
        version: str | None = None,
        cpe: str | None = None,
        guess: str | None = None,
        verified: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        ts = seen_at or utc_now()
        row = self.conn.execute(
            """
            INSERT INTO port (
                host_id, proto, portid, state, reason, service_name, tunnel,
                product, version, cpe, guess_scheme, verified, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(host_id, proto, portid) DO UPDATE SET
                state        = excluded.state,
                reason       = COALESCE(excluded.reason, port.reason),
                service_name = COALESCE(excluded.service_name, port.service_name),
                tunnel       = COALESCE(excluded.tunnel, port.tunnel),
                product      = COALESCE(excluded.product, port.product),
                version      = COALESCE(excluded.version, port.version),
                cpe          = COALESCE(excluded.cpe, port.cpe),
                guess_scheme = COALESCE(excluded.guess_scheme, port.guess_scheme),
                verified     = COALESCE(excluded.verified, port.verified),
                last_seen    = excluded.last_seen
            RETURNING id
            """,
            (
                host_id,
                proto,
                portid,
                state,
                reason,
                service_name,
                tunnel,
                product,
                version,
                cpe,
                guess,
                verified,
                ts,
                ts,
            ),
        ).fetchone()
        return int(row["id"])

    def upsert_port(
        self,
        host_id: int,
        proto: str,
        portid: int,
        state: str,
        *,
        reason: str | None = None,
        service_name: str | None = None,
        tunnel: str | None = None,
        product: str | None = None,
        version: str | None = None,
        cpe: str | None = None,
        guess: str | None = None,
        verified: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        with self.transaction():
            return self._upsert_port(
                host_id,
                proto,
                portid,
                state,
                reason=reason,
                service_name=service_name,
                tunnel=tunnel,
                product=product,
                version=version,
                cpe=cpe,
                guess=guess,
                verified=verified,
                seen_at=seen_at,
            )

    def _upsert_vhost(
        self,
        port_id: int,
        name: str = "",
        *,
        source: str = "default",
        is_wildcard: bool = False,
        seen_at: str | None = None,
    ) -> int:
        ts = seen_at or utc_now()
        normalized = name.strip().lower().rstrip(".")
        row = self.conn.execute(
            """
            INSERT INTO vhost (port_id, name, source, is_wildcard, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(port_id, name) DO UPDATE SET
                is_wildcard = MAX(vhost.is_wildcard, excluded.is_wildcard),
                last_seen   = excluded.last_seen
            RETURNING id
            """,
            (port_id, normalized, source, int(is_wildcard), ts, ts),
        ).fetchone()
        return int(row["id"])

    def upsert_vhost(
        self,
        port_id: int,
        name: str = "",
        *,
        source: str = "default",
        is_wildcard: bool = False,
        seen_at: str | None = None,
    ) -> int:
        with self.transaction():
            return self._upsert_vhost(
                port_id, name, source=source, is_wildcard=is_wildcard, seen_at=seen_at
            )

    def update_port_verified(
        self,
        port_id: int,
        verified: str,
        *,
        seen_at: str | None = None,
    ) -> None:
        ts = seen_at or utc_now()
        with self.transaction():
            self.conn.execute(
                "UPDATE port SET verified = ?, last_seen = ? WHERE id = ?",
                (verified, ts, port_id),
            )

    def upsert_endpoint(
        self,
        port_id: int,
        vhost_id: int,
        method: str,
        path: str,
        *,
        status_code: int | None = None,
        digest: str | None = None,
        seen_at: str | None = None,
    ) -> int:
        ts = seen_at or utc_now()
        with self.transaction():
            row = self.conn.execute(
                """
                INSERT INTO endpoint (
                    port_id, vhost_id, method, path, status_code, digest, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(port_id, vhost_id, method, path) DO UPDATE SET
                    status_code = COALESCE(excluded.status_code, endpoint.status_code),
                    digest      = COALESCE(excluded.digest, endpoint.digest),
                    last_seen   = excluded.last_seen
                RETURNING id
                """,
                (port_id, vhost_id, method.upper(), path, status_code, digest, ts, ts),
            ).fetchone()
            return int(row["id"])

    # ------------------------------------------------------------------
    # Handoff queue & lease lifecycle (FR-6)
    # ------------------------------------------------------------------

    def _enqueue_handoff(
        self,
        port_id: int,
        url: str,
        vhost: str = "",
        *,
        now: str | None = None,
    ) -> bool:
        ts = now or utc_now()
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO handoff (
                port_id, url, vhost, state, created_at, updated_at
            ) VALUES (?, ?, ?, 'pending', ?, ?)
            """,
            (port_id, url, vhost.strip().lower().rstrip("."), ts, ts),
        )
        return cur.rowcount > 0

    def enqueue_handoff(
        self,
        port_id: int,
        url: str,
        vhost: str = "",
        *,
        now: str | None = None,
    ) -> bool:
        with self.transaction():
            return self._enqueue_handoff(port_id, url, vhost, now=now)

    def lease_handoffs(
        self,
        *,
        limit: int = 50,
        lease_seconds: int = 60,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically reclaim expired leases and lease up to `limit` pending handoffs."""
        bounded_limit = max(1, min(int(limit), 50))
        current_dt = now if now is not None else datetime.now(timezone.utc)
        now_str = current_dt.isoformat(timespec="microseconds").replace("+00:00", "Z")
        lease_until = _utc_plus(lease_seconds, base=current_dt)

        with self.transaction():
            self.conn.execute(
                """
                UPDATE handoff
                SET state = 'pending', lease_until = NULL, updated_at = ?
                WHERE state = 'leased' AND lease_until IS NOT NULL AND lease_until <= ?
                """,
                (now_str, now_str),
            )
            rows = self.conn.execute(
                """
                UPDATE handoff
                SET state = 'leased', lease_until = ?, updated_at = ?
                WHERE id IN (
                    SELECT id FROM handoff
                    WHERE state = 'pending'
                    ORDER BY id ASC
                    LIMIT ?
                )
                RETURNING id, port_id, url, vhost, state, lease_until
                """,
                (lease_until, now_str, bounded_limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def ack_handoffs(self, ids: Iterable[int], *, now: str | None = None) -> int:
        id_list = [int(i) for i in ids]
        if not id_list:
            return 0
        ts = now or utc_now()
        placeholders = ",".join("?" for _ in id_list)
        with self.transaction():
            cur = self.conn.execute(
                f"""
                UPDATE handoff
                SET state = 'acked', lease_until = NULL, updated_at = ?
                WHERE state = 'leased' AND id IN ({placeholders})
                """,
                [ts, *id_list],
            )
            return cur.rowcount

    def fail_handoffs(
        self,
        items: Sequence[tuple[int, str]],
        *,
        now: str | None = None,
    ) -> int:
        if not items:
            return 0
        ts = now or utc_now()
        updated = 0
        with self.transaction():
            for handoff_id, reason in items:
                cur = self.conn.execute(
                    """
                    UPDATE handoff
                    SET state = 'failed', lease_until = NULL, error_reason = ?, updated_at = ?
                    WHERE state = 'leased' AND id = ?
                    """,
                    (reason, ts, int(handoff_id)),
                )
                updated += cur.rowcount
        return updated

    def retry_failed_handoffs(
        self,
        ids: Iterable[int] | None = None,
        *,
        now: str | None = None,
    ) -> int:
        ts = now or utc_now()
        with self.transaction():
            if ids is None:
                cur = self.conn.execute(
                    """
                    UPDATE handoff
                    SET state = 'pending', lease_until = NULL, error_reason = NULL, updated_at = ?
                    WHERE state = 'failed'
                    """,
                    (ts,),
                )
                return cur.rowcount
            id_list = [int(i) for i in ids]
            if not id_list:
                return 0
            placeholders = ",".join("?" for _ in id_list)
            cur = self.conn.execute(
                f"""
                UPDATE handoff
                SET state = 'pending', lease_until = NULL, error_reason = NULL, updated_at = ?
                WHERE state = 'failed' AND id IN ({placeholders})
                """,
                [ts, *id_list],
            )
            return cur.rowcount

    # ------------------------------------------------------------------
    # Ingestion (FR-2 + FR-3 + FR-5 + FR-6)
    # ------------------------------------------------------------------

    def ingest_parsed_scan(
        self,
        scan_id: int,
        parsed_scan: ParsedScan,
        *,
        scheme_map: Mapping[int, str] | None = None,
        enqueue_handoffs: bool = True,
        seen_at: str | None = None,
    ) -> dict[str, int]:
        """Transactionally upsert a ParsedScan into the asset graph."""
        ts = seen_at or utc_now()
        counts = {"hosts": 0, "ports": 0, "vhosts": 0, "handoffs_enqueued": 0}

        with self.transaction():
            for host in parsed_scan.hosts:
                host_ostype = host.ostype
                if host_ostype is None:
                    for p in host.ports:
                        if p.ostype:
                            host_ostype = p.ostype
                            break
                host_id = self._upsert_host(
                    host.addr,
                    mac=host.mac,
                    vendor=host.vendor,
                    ostype=host_ostype,
                    seen_at=ts,
                )
                counts["hosts"] += 1

                hostnames = host.hostnames if host.hostnames else ("",)
                for hn in hostnames:
                    self.conn.execute(
                        """
                        INSERT INTO scan_host (scan_id, host_id, hostname, status)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(scan_id, host_id, hostname) DO UPDATE SET
                            status = excluded.status
                        """,
                        (scan_id, host_id, hn, host.status),
                    )

                for port in host.ports:
                    scheme = guess_scheme(
                        port.portid,
                        service_name=port.service_name,
                        tunnel=port.tunnel,
                        scheme_map=scheme_map,
                    )
                    port_id = self._upsert_port(
                        host_id,
                        port.proto,
                        port.portid,
                        port.state,
                        reason=port.reason,
                        service_name=port.service_name,
                        tunnel=port.tunnel,
                        product=port.product,
                        version=port.version,
                        cpe=port.cpe,
                        guess=scheme,
                        seen_at=ts,
                    )
                    counts["ports"] += 1

                    self.conn.execute(
                        """
                        INSERT INTO scan_port (scan_id, port_id, state, reason, service_name, version)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(scan_id, port_id) DO UPDATE SET
                            state        = excluded.state,
                            reason       = excluded.reason,
                            service_name = excluded.service_name,
                            version      = excluded.version
                        """,
                        (scan_id, port_id, port.state, port.reason, port.service_name, port.version),
                    )

                    # Sentinel default vhost row eliminates SQLite NULL uniqueness duplicates.
                    self._upsert_vhost(port_id, "", source="default", seen_at=ts)

                    for san in port.sans:
                        self._upsert_vhost(
                            port_id,
                            san.value,
                            source="san",
                            is_wildcard=san.is_wildcard,
                            seen_at=ts,
                        )
                        counts["vhosts"] += 1

                    if enqueue_handoffs and port.state == "open" and scheme is not None:
                        url_host = _format_host_for_url(host.addr)
                        url = f"{scheme}://{url_host}:{port.portid}/"
                        if self._enqueue_handoff(port_id, url, vhost="", now=ts):
                            counts["handoffs_enqueued"] += 1

        return counts

    # ------------------------------------------------------------------
    # Audit, findings, and changes
    # ------------------------------------------------------------------

    def record_scope_check(
        self,
        decision: ScopeDecision,
        *,
        action: str,
        checked_at: str | None = None,
    ) -> int:
        ts = checked_at or utc_now()
        with self.transaction():
            cur = self.conn.execute(
                """
                INSERT INTO scope_check (action, target, resolved_ip, allowed, rule_matched, checked_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    action,
                    decision.target,
                    decision.resolved_ip,
                    int(decision.allowed),
                    decision.rule_matched,
                    ts,
                ),
            )
            return int(cur.lastrowid)

    def record_asymmetric_finding(
        self,
        host_id: int,
        port_id: int,
        kind: str,
        evidence: Mapping[str, Any],
        *,
        detected_at: str | None = None,
    ) -> bool:
        ts = detected_at or utc_now()
        canonical_evidence = canonical_json(dict(evidence))
        with self.transaction():
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO asymmetric_finding (
                    host_id, port_id, kind, evidence_json, detected_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (host_id, port_id, kind, canonical_evidence, ts),
            )
            return cur.rowcount > 0

    def record_change(
        self,
        dedup_key: str,
        kind: str,
        subject: str,
        *,
        scan_id: int | None = None,
        detail: Mapping[str, Any] | None = None,
        detected_at: str | None = None,
    ) -> bool:
        ts = detected_at or utc_now()
        detail_json = canonical_json(dict(detail)) if detail is not None else None
        with self.transaction():
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO change (
                    dedup_key, scan_id, kind, subject, detail_json, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (dedup_key, scan_id, kind, subject, detail_json, ts),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Inspection helpers
    # ------------------------------------------------------------------

    def row_counts(self) -> dict[str, int]:
        tables = (
            "scan",
            "host",
            "scan_host",
            "port",
            "scan_port",
            "vhost",
            "endpoint",
            "session",
            "handoff",
            "asymmetric_finding",
            "change",
            "scope_check",
        )
        return {
            t: int(self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            for t in tables
        }
