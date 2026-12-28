# Changelog

All notable changes to NetStitch are documented in this file.

## [0.3.0] — 2026-12-28

### Added
- **Burp Suite UI Tab (`burp-ext/`):** themed **NetStitch** tab registered via Montoya `2023.1` `UserInterface.registerSuiteTab` (`NetStitchTab.java`, `ExtensionStatus.java`, `ExtensionStatusTest.java`) with live bridge status (`CONNECTED` / `OFFLINE` / `PAUSED` / `NO TOKEN`), Pause/Resume polling toggle, handoff/redirect/session-replay counters, bounded 100-entry UTC activity table, and runtime Load/Clear `FR-9` Session JSON controls (metadata only — zero secret values stored or displayed per `I-4`). Deregisters cleanly on extension unload.

## [0.2.0] — 2026-12-28

### Added
- **Masscan fast-sweep discovery adapter (`NFR-8`):** `netstitch.discovery.masscan` (`parse_masscan_json`, `ingest_masscan_file`) and CLI `netstitch import-masscan <file>` ingesting Masscan `-oJ` JSON arrays and streaming JSONL (including trailing commas, IPv4-mapped IPv6, and `{"finished": 1}` trailers) into the normalized `ParsedScan` model with strict per-host `C1` scope enforcement.
- **SARIF 2.1.0 report export:** `netstitch.report.sarif` (`build_sarif_dict`, `render_sarif_report`, `write_sarif_report`) and CLI `netstitch report --format sarif` emitting deterministic, secret-free SARIF 2.1.0 with `partialFingerprints` for CI/CD and defect trackers.
- **Live Docker Lab E2E CI job:** `lab/verify_e2e.py` + `lab/nginx/Dockerfile.tls` (prebaked `openssl` for air-gapped `internal: true` runs) running real `nmap`, TLS `h2` ALPN, `ssl-cert` SAN salvage, SNI vhost replay, WebSocket `101`, `h2c`, TCP echo, diff, reports, and invariants `I-1`–`I-3`.

### Fixed
- **`FR-3` `guess_scheme()` on Nmap table names (`4ff1cdf`):** Only definite non-web services (`ssh`, `ftp`, `mysql`, etc.) return `None`; unknown and historical table-named ports (e.g., `8081` → `blackice-icecap`, `9200` → `wap-wsp`, `8500` → `fmtp`) now properly fall back to the curated `(port → scheme)` map.

## [0.1.0] — 2026-12-27

First CI-verified release implementing [NetStitch_SRS_v0.4.md](./NetStitch_SRS_v0.4.md) (`FR-1`–`FR-19`, `NFR-1`–`NFR-8`, `I-1`–`I-4`).

### Added
- **P0 Foundation:** shared dataclasses (`netstitch.models`), fail-closed IPv4/IPv6 CIDR & domain allowlist/denylist (`netstitch.scope`) with post-DNS rebinding protection and anti-argv-injection validators, SQLite WAL asset graph (`netstitch.graph`, schema v1 DDL, migrations, idempotent natural-key upserts, sentinel default vhost, atomic handoff leasing), safe Nmap XML `1.04+`/`1.05` parser (`netstitch.nmap.parser`, `defusedxml` + DTD/entity pre-screen, `ssl-cert` SAN salvage), and `guess_scheme` (`netstitch.nmap.scheme`).
- **P1 MVP:** TOML config loader (`netstitch.config`), controlled Nmap subprocess wrapper (`netstitch.nmap.runner` with `standard`/`full_state` profiles and `--dry-run`), authenticated loopback HTTP/JSON bridge (`netstitch.bridge.server` with 256-bit bearer token, anti-CSRF/DNS-rebinding checks, `/health`, `/pending`, `/ack`, `/fail`, `/observe`, `/events`, `/provenance`), deterministic Markdown reporter (`netstitch.report.markdown`), CLI (`netstitch`), and Java 17 / Montoya `2023.1` Burp extension (`burp-ext/`).
- **P2 Differentiators:** redacted append-only UTC JSONL operator log (`netstitch.oplog`), per-resolved-IP `TrafficGovernor`, active fingerprinting (`http`/`https`/`h2`/`h2c`/`ws`/`wss`/`non-http`, optional `cryptography` DER X.509 SAN extraction), SNI-aware vhost replay with baseline noise normalization and strict `--exclude` precedence, asymmetric-state detector (`ASYM_FILTERED`, `ASYM_OPEN_DROP`, `ASYM_REASON_DIFF`), scan-scope-aware diff engine (`netstitch.diff`), and `ReverseSyncWorker`.
- **P3 Advanced Workflows:** origin-scoped named auth profiles / "master request" (`netstitch.session` & `burp-ext/.../SessionProfile.java`, memory-only secrets), full provenance resolver (`netstitch.provenance`), continuous headless `watch` mode with cross-platform lockfile & retention pruning (`netstitch.watch`), and XSS-safe HTML reporting (`netstitch.report.html`).
- **CI, Container & Lab:** GitHub Actions CI (Python `3.11`–`3.13` + `defusedxml` + `cryptography` + coverage gates, JDK 17 Gradle build + JUnit 5 tests, Docker smoke test), automated tag-triggered GitHub Release workflow, `Dockerfile`, `netstitch.toml.example`, and isolated `172.30.0.0/24` Docker verification lab (`lab/`).
- **CLI:** added `--version` flag.
