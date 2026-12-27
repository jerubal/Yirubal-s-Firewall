# NetStitch

Unified Network–Web Attack Surface Stitching Tool — implementing [NetStitch_SRS_v0.4.md](./NetStitch_SRS_v0.4.md).

## Implementation Status

All Python phases (`P0`–`P3`) and the `burp-ext/` Montoya consumer project are implemented:

- **P0 — Foundation:** `netstitch.models`, `netstitch.scope` (fail-closed IPv4/IPv6 CIDR & domain allowlist/denylist, post-DNS rebinding guard, anti-argv-injection), `netstitch.graph` (SQLite WAL schema v1, Appendix A DDL, migrations, idempotent upserts, sentinel uniqueness, handoff leasing), `netstitch.nmap.parser` (XML `1.04+`/`1.05`, `ssl-cert` SAN salvage, XXE/entity guard), `netstitch.nmap.scheme`.
- **P1 — MVP:** `netstitch.config` (TOML loader), `netstitch.nmap.runner` (safe `--` subprocess wrapper, `standard`/`full_state` profiles, `--dry-run`), `netstitch.bridge.server` (loopback HTTP/JSON server, bearer token, anti-CSRF/DNS-rebinding, `/health`, `/pending`, `/ack`, `/fail`, `/observe`, `/events`, `/provenance`), `netstitch.report.markdown`, `netstitch.cli`, and `burp-ext/` (Java 17 bytecode, Montoya API `2023.1`, Community & Pro).
- **P2 — Differentiators:** `netstitch.oplog` (redacted UTC JSONL), `netstitch.probe` (per-IP `TrafficGovernor`, active fingerprinting `http`/`https`/`h2`/`h2c`/`ws`/`wss`/`non-http`, SNI-aware vhost replay with noise normalization & strict domain-scope mode), `netstitch.asymmetry` (`ASYM_FILTERED`, `ASYM_OPEN_DROP`, `ASYM_REASON_DIFF`), `netstitch.diff` (scan-scope-aware diffing), `netstitch.bridge.reverse_sync`.
- **P3 — Advanced Workflows:** `netstitch.session` (origin-scoped named auth profiles / "master request", memory-only secrets, cookie + JWT support), `netstitch.provenance` (full chain resolver + `GET /provenance`), `netstitch.watch` (exclusive lockfile, headless loop / `--once` cron mode, graceful shutdown, retention pruning), `netstitch.report.html` (XSS-safe self-contained HTML report).

## CLI Commands

```bash
netstitch scan --scope 10.0.0.0/24 --dry-run 10.0.0.10
netstitch probe --scope 10.0.0.0/24 --db netstitch.db
netstitch serve --scope 10.0.0.0/24 --db netstitch.db
netstitch diff --before 1 --after 2 --db netstitch.db --json
netstitch watch --scope 10.0.0.0/24 --once --db netstitch.db 10.0.0.10
netstitch provenance --db netstitch.db --json
netstitch report --db netstitch.db --format markdown --out report.md
```

## Development & Testing

With `pytest` installed:
```bash
pip install -e ".[dev]"
pytest --cov=netstitch
```

Without external packages (stdlib only):
```bash
python -m unittest discover -s tests -t . -v
```

## Configuration, CI & Isolated Docker Lab

- Example config: [netstitch.toml.example](./netstitch.toml.example)
- CI pipeline: [.github/workflows/ci.yml](./.github/workflows/ci.yml) (Python `3.11`–`3.13` `pytest` + `defusedxml` + coverage gates, and JDK 17 Gradle build for `burp-ext/`)
- Isolated Docker verification lab: [lab/README.md](./lab/README.md) (`nginx` HTTP, TLS/`h2` + SAN vhosts, TCP echo, WebSocket, `h2c`, and containerized `netstitch` + `nmap`)
