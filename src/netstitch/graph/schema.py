"""SQLite schema v1 (Appendix A of NetStitch SRS v0.4) and helpers."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

SCHEMA_V1_SQL = """
CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    profile      TEXT NOT NULL,
    port_spec    TEXT NOT NULL,
    scope_json   TEXT NOT NULL,
    exclude_json TEXT NOT NULL,
    argv_json    TEXT NOT NULL,
    exit_code    INTEGER,
    stderr_tail  TEXT
);

CREATE TABLE IF NOT EXISTS host (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    addr       TEXT NOT NULL UNIQUE,
    mac        TEXT,
    vendor     TEXT,
    ostype     TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_host (
    scan_id  INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    host_id  INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL DEFAULT '',
    status   TEXT NOT NULL,
    PRIMARY KEY (scan_id, host_id, hostname)
);

CREATE TABLE IF NOT EXISTS port (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id      INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
    proto        TEXT NOT NULL,
    portid       INTEGER NOT NULL CHECK (portid BETWEEN 1 AND 65535),
    state        TEXT NOT NULL,
    reason       TEXT,
    service_name TEXT,
    tunnel       TEXT,
    product      TEXT,
    version      TEXT,
    cpe          TEXT,
    guess_scheme TEXT CHECK (guess_scheme IN ('http','https') OR guess_scheme IS NULL),
    verified     TEXT CHECK (verified IN ('http','https','h2','h2c','ws','wss','non-http','unknown') OR verified IS NULL),
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    UNIQUE (host_id, proto, portid)
);

CREATE TABLE IF NOT EXISTS scan_port (
    scan_id      INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    port_id      INTEGER NOT NULL REFERENCES port(id) ON DELETE CASCADE,
    state        TEXT NOT NULL,
    reason       TEXT,
    service_name TEXT,
    version      TEXT,
    PRIMARY KEY (scan_id, port_id)
);

CREATE TABLE IF NOT EXISTS vhost (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id     INTEGER NOT NULL REFERENCES port(id) ON DELETE CASCADE,
    name        TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL CHECK (source IN ('default','san','ptr','host-header')),
    is_wildcard INTEGER NOT NULL DEFAULT 0 CHECK (is_wildcard IN (0,1)),
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE (port_id, name)
);

CREATE TABLE IF NOT EXISTS endpoint (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id     INTEGER NOT NULL REFERENCES port(id) ON DELETE CASCADE,
    vhost_id    INTEGER NOT NULL REFERENCES vhost(id) ON DELETE CASCADE,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status_code INTEGER,
    digest      TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE (port_id, vhost_id, method, path)
);

CREATE TABLE IF NOT EXISTS session (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL UNIQUE,
    scope_json        TEXT NOT NULL,
    header_names_json TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    expires_at        TEXT
);

CREATE TABLE IF NOT EXISTS handoff (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id      INTEGER NOT NULL REFERENCES port(id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    vhost        TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL CHECK (state IN ('pending','leased','acked','failed')),
    lease_until  TEXT,
    error_reason TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (port_id, url, vhost)
);

CREATE INDEX IF NOT EXISTS idx_handoff_state_lease ON handoff (state, lease_until);

CREATE TABLE IF NOT EXISTS asymmetric_finding (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id       INTEGER NOT NULL REFERENCES host(id) ON DELETE CASCADE,
    port_id       INTEGER NOT NULL REFERENCES port(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('ASYM_FILTERED','ASYM_OPEN_DROP','ASYM_REASON_DIFF')),
    evidence_json TEXT NOT NULL,
    detected_at   TEXT NOT NULL,
    UNIQUE (port_id, kind, evidence_json)
);

CREATE TABLE IF NOT EXISTS change (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key   TEXT NOT NULL UNIQUE,
    scan_id     INTEGER REFERENCES scan(id) ON DELETE SET NULL,
    kind        TEXT NOT NULL CHECK (kind IN (
        'new_host','gone_host','new_port','gone_port',
        'new_endpoint','gone_endpoint','service_version_changed',
        'new_vhost','asymmetric_finding','out_of_scope_seen'
    )),
    subject     TEXT NOT NULL,
    detail_json TEXT,
    detected_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_change_detected_at ON change (detected_at);

CREATE TABLE IF NOT EXISTS scope_check (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    action       TEXT NOT NULL,
    target       TEXT NOT NULL,
    resolved_ip  TEXT,
    allowed      INTEGER NOT NULL CHECK (allowed IN (0,1)),
    rule_matched TEXT,
    checked_at   TEXT NOT NULL
);
"""


def utc_now() -> str:
    """Return a UTC ISO-8601 timestamp safe for lexical ordering."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    """Serialize JSON canonically so uniqueness/diff checks are deterministic."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def enforce_private_permissions(db_path: str | Path) -> None:
    """Apply mode 0600 to SQLite DB and its WAL/SHM sidecar files (NFR-6)."""
    if str(db_path) == ":memory:":
        return
    base = Path(db_path)
    for candidate in (base, Path(f"{base}-wal"), Path(f"{base}-shm")):
        if candidate.exists():
            os.chmod(candidate, 0o600)


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Ensure schema_version exists and apply pending migrations idempotently."""
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_version (
            version    INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )
    row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    current = int(row[0]) if row and row[0] is not None else 0

    if current < 1:
        conn.executescript(SCHEMA_V1_SQL)
        conn.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
            (1, utc_now()),
        )
        current = 1

    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema version {current} is newer than supported version {SCHEMA_VERSION}"
        )

    return current
