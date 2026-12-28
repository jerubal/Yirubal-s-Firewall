# NetStitch

[![CI](https://github.com/jerubal/Yirubal-s-Firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/jerubal/Yirubal-s-Firewall/actions/workflows/ci.yml)

Unified Network–Web Attack Surface Stitching Tool — implementing the finalized [NetStitch_SRS_v0.4.md](./NetStitch_SRS_v0.4.md) (`v0.3.0`).

> *Repository naming note:* This project's GitHub repository is named `Yirubal-s-Firewall`; the tool, Python package, CLI binary (`netstitch`), and Burp extension are branded **NetStitch**.

## Implemented Architecture (`FR-1`–`FR-19`)

- **P0 — Foundation:** `netstitch.models`, `netstitch.scope` (fail-closed IPv4/IPv6 CIDR & domain allowlist/denylist, post-DNS rebinding guard, anti-argv-injection), `netstitch.graph` (SQLite WAL schema v1, Appendix A DDL, migrations, idempotent upserts, sentinel uniqueness, handoff leasing), `netstitch.nmap.parser` (XML `1.04+`/`1.05`, `ssl-cert` SAN salvage, XXE/entity guard), `netstitch.nmap.scheme`.
- **P1 — MVP:** `netstitch.config` (TOML loader), `netstitch.nmap.runner` (safe `--` subprocess wrapper, `standard`/`full_state` profiles, `--dry-run`), `netstitch.bridge.server` (loopback HTTP/JSON server, bearer token, anti-CSRF/DNS-rebinding, `/health`, `/pending`, `/ack`, `/fail`, `/observe`, `/events`, `/provenance`), `netstitch.report.markdown`, `netstitch.cli`, and `burp-ext/` (Java 17 bytecode, Montoya API `2023.1`, Community & Pro, JUnit 5 tests).
- **P2 — Differentiators:** `netstitch.oplog` (redacted UTC JSONL), `netstitch.probe` (per-IP `TrafficGovernor`, active fingerprinting `http`/`https`/`h2`/`h2c`/`ws`/`wss`/`non-http`, optional `cryptography` DER X.509 SAN extractor, SNI-aware vhost replay with noise normalization & strict exclude precedence), `netstitch.asymmetry` (`ASYM_FILTERED`, `ASYM_OPEN_DROP`, `ASYM_REASON_DIFF`), `netstitch.diff` (scan-scope-aware diffing), `netstitch.bridge.reverse_sync`.
- **P3 — Advanced Workflows:** `netstitch.session` & `burp-ext/.../SessionProfile.java` (origin-scoped named auth profiles / "master request", memory-only secrets, cookie + JWT support via `NETSTITCH_SESSION_FILE`), `netstitch.provenance` (full chain resolver + `GET /provenance`), `netstitch.watch` (cross-platform lockfile, headless loop / `--once` cron mode, graceful shutdown, retention pruning), `netstitch.report.html` (XSS-safe self-contained HTML report).
- **v0.2.0 Additions:** `netstitch.discovery.masscan` (`NFR-8` fast-sweep `-oJ` JSON/JSONL adapter via `netstitch import-masscan`), `netstitch.report.sarif` (SARIF 2.1.0 CI/CD export via `netstitch report --format sarif`), and live Docker Lab E2E CI (`lab/verify_e2e.py`).
- **v0.3.0 Additions:** themed **NetStitch** Burp Suite UI tab (`NetStitchTab.java` / `ExtensionStatus.java`) with bridge status, Pause/Resume toggle, live metrics, bounded activity log, and secret-free runtime `FR-9` session loader.

## Quick Start

```bash
pip install -e ".[tls]"   # optional: adds defusedxml + cryptography DER SAN support

netstitch --version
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
pip install -e ".[dev,tls]"
pytest --cov=netstitch
```

Without external packages (stdlib only):
```bash
python -m unittest discover -s tests -t . -v
```

## Configuration, CI, Releases & Isolated Docker Lab

- Example config: [netstitch.toml.example](./netstitch.toml.example)
- Changelog: [CHANGELOG.md](./CHANGELOG.md)
- CI pipeline: [.github/workflows/ci.yml](./.github/workflows/ci.yml) (Python `3.11`–`3.13` `pytest` + `defusedxml` + `cryptography` + coverage gates, JDK 17 Gradle build + JUnit 5 for `burp-ext/`, and Docker smoke build)
- Release pipeline: [.github/workflows/release.yml](./.github/workflows/release.yml) (attaches Python wheel/sdist, `netstitch-burp-ext.jar`, and `SHA256SUMS.txt` on `v*` tags)
- Isolated Docker verification lab: [lab/README.md](./lab/README.md) (`nginx` HTTP, TLS/`h2` + SAN vhosts, TCP echo, WebSocket, `h2c`, and containerized `netstitch` + `nmap`)
