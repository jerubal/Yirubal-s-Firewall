# Software Requirements Specification — NetStitch

**Unified Network–Web Attack Surface Stitching Tool**  
**Version:** 0.4 (Final — Implemented & CI-Verified)  
**Date:** December 2026  
**Supersedes:** [NetStitch_SRS_v0.3.pdf](./NetStitch_SRS_v0.3.pdf)

---

## Revision History (v0.3 → v0.4)

| Area | Key Changes from v0.3 |
| :--- | :--- |
| **Traceability (§3, §7, §9)** | Reconciled priority vs. delivery phase mismatches: moved `FR-10` to **P2 (Phase 2)** to match §7/§9 MVP scope; assigned `FR-4` and `FR-19` to **Phase 2**; scoped `FR-16` into core Markdown (**P1/Phase 1**) + optional HTML (**P3**); aligned `FR-9`/`FR-13`/`FR-15` in **Phase 3**. Added a full traceability matrix in §7. |
| **FR-1 vs. FR-11 Conflict** | Made `--open` configurable via scan profiles; defined bounded filtered-port re-probing and clarified two-pass/multi-vantage semantics for `FR-11(c)`. |
| **Data Model (§6, Appendix A)** | Changed `host` from `(scan_id, addr)` to natural key `(addr)` with `scan_host`/`scan_port` observation tables so idempotent upserts actually work. Added missing `scan`, `session`, `asymmetric_finding`, and `scope_check` tables. Fixed SQLite `NULL` uniqueness trap using non-null defaults (`""` / sentinel vhost) and `COALESCE` indexes. Inlined SQLite v1 DDL in Appendix A to remove dangling "design doc" references. |
| **Bridge Contract (§5, FR-6, FR-8)** | Added `leased` state with lease timeout to satisfy disjoint `GET /pending` calls safely across crashes. Added `POST /fail`, `POST /observe`, `POST /events`, and `GET /health`. Added per-run bearer token auth, strict `Host` check, and `Content-Type` validation against CSRF/DNS rebinding. |
| **Constraints (C1–C5)** | Split `C4` (deduplication vs. explicit re-probing in `watch`/refresh); extended `C2` rate limits explicitly to Nmap; corrected `C3` Montoya claim (`Logger` + `Site Map`, not Proxy HTTP History) and included `FR-12` raw-TLS vhost replay in `probe/` scope; added fail-closed / post-DNS IP checks to `C1`; explicitly stated Burp Community Edition support in `C5`. |
| **Technical Accuracy (§2.4, §3)** | Targeted **Java 17 bytecode** for Burp ≥ 2023.1 compatibility; accepted Nmap XML **v1.04+** (Nmap 7.80+); documented WSL2 ↔ Windows networking; removed `ssl-enum-ciphers` from SAN salvage (`ssl-cert` only); added `<service tunnel="ssl">` check; switched curated web ports to `(port → scheme)` map (`10250 → https`); clarified `h2` (ALPN) vs. `h2c` (prior-knowledge) and `ws` probe limits; removed dangling `wordlist` vhost fuzzing references. |
| **Security Hardening (§3.6, NFR-6)** | Added origin/SSO-group scoping for `FR-9` session replay; added `--exclude` denylist, IPv6/IPv4-mapped IPv6, and post-DNS IP validation to `FR-17`; added `--` separator and strict sanitization for Nmap argv; extended `chmod 600` to `-wal`/`-shm`, oplog, token file, and reports; mandated safe XML parsing (`defusedxml`). |
| **Open Decisions (§10)** | Recorded proposed resolutions for transport and `FR-9` session source; added three pre-freeze decisions (default `/24` port set/rates, baseline tool versions, filtered-port re-probe policy). |

---

## Contents

1. [Introduction](#1-introduction)
2. [Overall Description](#2-overall-description)
3. [Functional Requirements](#3-functional-requirements)
4. [Non-Functional Requirements](#4-non-functional-requirements)
5. [External Interfaces](#5-external-interfaces)
6. [Data Model Summary & Invariants](#6-data-model-summary--invariants)
7. [Traceability Matrix & Verification Plan](#7-traceability-matrix--verification-plan)
8. [Risks & Mitigations](#8-risks--mitigations)
9. [Delivery Plan](#9-delivery-plan)
10. [Open Decisions](#10-open-decisions)
- [Appendix A: SQLite Schema v1 (DDL)](#appendix-a-sqlite-schema-v1-ddl)

---

## 1. Introduction

### 1.1 Purpose
This SRS defines the requirements for **NetStitch**, a tool that merges network-layer discovery (Nmap) and application-layer testing (Burp Suite) into a single shared-state pipeline. It is written for: (a) implementers building the tool, (b) reviewers validating scope and safety, and (c) future maintainers. It follows the structure of IEEE 830 / ISO/IEC/IEEE 29148 adapted for a small-team open-source project.

### 1.2 Problem Statement
In current practice, network reconnaissance and web testing are separated by a manual gap:
- Nmap output is a dead text file — ports it finds never automatically enter the web tester's scope, sitemap, or session context.
- Burp Suite cannot discover an HTTP service until a human types its URL.
- No lightweight tool correlates both layers: a firewall that blocks probes but admits real traffic, vhosts hiding behind TLS SANs on odd ports, or an authenticated session that should apply to a sibling service discovered later remain invisible.
- Pipeline tools (`naabu → httpx → nuclei`) solve velocity, not state: they are headless, forget state between runs, and do not integrate with interactive human testing in Burp.

### 1.3 Product Vision
NetStitch maintains a persistent **asset graph** (hosts, ports, vhosts, endpoints, sessions, observations, changes) read and written by two drivers: a network driver (Nmap adapter) and an application driver (Burp Suite via a Montoya extension). Discovery in either layer automatically seeds scoped work in the other. Every artifact carries provenance; every run can diff against prior observations.

> **Design Axiom (binding for all requirements):** NetStitch is a bridge and correlation layer, not a scanner. It shall delegate scanning (Burp Pro Active Scan, Nuclei) and fuzzing (Intruder, ffuf) to existing engines. Any feature that reimplements vulnerability scanning or fuzzing payloads is out of scope.

### 1.4 Scope
- **In scope:** port → scope synchronization, service fingerprinting, SAN/PTR/Host-header vhost seeding & replay, session-aware handoff (origin-scoped), asymmetric-state correlation, provenance, continuous diffing, reporting, operator logging, strict scope/rate governance.
- **Out of scope:** vulnerability scanning engines, fuzzing payload generation, wordlist-based vhost brute forcing, exploitation, cloud asset discovery, mobile/thick-client testing, NASL/Nessus integration (v2 candidates only).

### 1.5 Definitions

| Term | Definition |
| :--- | :--- |
| **Allowlist / Scope** | Operator-declared set of authorized IPs, CIDRs, and domains (`--scope`), minus optional exclusions (`--exclude`). Fail-closed: empty scope denies all egress. |
| **Asset graph** | Single-file SQLite database (WAL mode) storing hosts, ports, observations, vhosts, endpoints, sessions, handoffs, findings, scope checks, and changes. |
| **Asymmetric state** | Disagreement between Nmap's port state/reason and an observed application-layer response (e.g., filtered port that answers HTTP). |
| **Bridge** | Authenticated localhost JSON/HTTP queue server facilitating bidirectional communication between the asset graph and the Burp extension. |
| **`guess_scheme`** | Heuristic protocol guess (`http`, `https`, or `null`) derived from Nmap service/tunnel metadata and a curated port-to-scheme map prior to active probing. |
| **Handoff** | A queued instruction for the Burp extension (e.g., "include URL in scope, send request through Burp, add to Site Map"). |
| **Lease** | Temporary exclusive lock granted to a bridge consumer when fetching `pending` handoffs via `GET /pending`; reverts to `pending` on lease expiry if unacked. |
| **Material difference** | Response difference during vhost replay that persists after normalizing dynamic noise (timestamps, request IDs, nonces) against a double-fetched default baseline. |
| **Oplog** | Append-only, UTC-timestamped JSONL operator log with secrets redacted (`chmod 600`), sufficient to reconstruct an engagement. |
| **Provenance** | The chain `host → port → service (product/version) → vhost → endpoint` attached to artifacts and findings. |
| **Tier-1 value** | MVP workflow: single command chain (`scan → serve`) populating Burp's scope and Site Map for a `/24` with zero manual copy/paste. |
| **`verified`** | Protocol classification confirmed by active fingerprinting (`FR-10`): `{http, https, h2, h2c, ws, wss, non-http, unknown}`. |

### 1.6 Stakeholders

| Role | Interest |
| :--- | :--- |
| Pentester / bug bounty hunter (primary) | Zero-handoff workflow; Burp Community & Pro compatibility; findings with provenance |
| Red-team operator | Session-aware coverage of non-standard ports; strict noise/rate controls |
| SOC / target defenders (indirect) | Predictable, rate-limited, scope-bounded, attributable traffic |
| Maintainer | Modular core testable without Burp/Nmap installed; minimal coupling |

---

## 2. Overall Description

### 2.1 Product Perspective
NetStitch is a standalone orchestrator embedding into an existing workflow: Nmap remains the network engine; Burp Suite remains the manual-testing cockpit. NetStitch runs as:
1. a Python CLI/daemon (`netstitch`), and
2. a Java Montoya Burp extension (`burp-ext`), communicating over an authenticated localhost HTTP/JSON bridge.

### 2.2 Architecture Overview

```mermaid
flowchart LR
    subgraph CLI ["NetStitch Core (Python)"]
        SCOPE["scope gate (C1)"]
        NMAP["nmap adapter (runner, parser, SAN salvage)"]
        GRAPH[("asset graph\nSQLite WAL")]
        PROBE["probe / fingerprint /\nvhost replay (C2)"]
        DIFF["diff engine"]
        REPORT["report generator"]
        OPLOG[("oplog\nJSONL (600)")]
        BRIDGE["bridge HTTP :8765\n(loopback + bearer token)"]
    end

    BURP["Burp Montoya ext (Java)"]
    TARGET(("Target Network\n(in-scope only)"))

    NMAP -- "XML (1.04+)" --> GRAPH
    SCOPE -. "enforces C1" .-> NMAP
    SCOPE -. "enforces C1" .-> PROBE
    SCOPE -. "enforces C1" .-> BRIDGE
    PROBE -- "verified / vhosts / asym" --> GRAPH
    NMAP -- "targets" --> TARGET
    PROBE -- "rate-limited probes" --> TARGET
    GRAPH <--> DIFF
    GRAPH --> REPORT
    GRAPH <--> BRIDGE
    BRIDGE -- "GET /pending" --> BURP
    BURP -- "POST /ack, /fail" --> BRIDGE
    BURP -- "POST /observe, /events (FR-4)" --> BRIDGE
    BRIDGE -- "reverse-sync job" --> NMAP
    CLI -. "redacted audit" .-> OPLOG
```

**Modules:** `scope` (matcher, DNS/IP validator, denylist), `nmap` (runner, XML parser, SAN salvage), `graph` (schema, migrations, single-writer repo, models), `probe` (fingerprint, vhost replay, raw TLS/SNI HTTP client, rate limiter), `bridge` (authenticated handoff & reverse-sync server), `diff`, `report`, `oplog`, `burp-ext` (Java).

### 2.3 User Classes
- **Operator** — runs CLI commands, reads Markdown/JSON reports. Needs no Burp expertise for scan/probe/diff/report.
- **Burp user** — loads the extension in Burp Community or Pro; discovered HTTP assets appear in Target Site Map and Scope.
- **Automation / CI** — headless `scan → probe → diff → report` runs with no GUI dependencies.

### 2.4 Operating Environment
- **OS:** Linux (primary), macOS (secondary), Windows via WSL2 for the network lane.
  - *WSL2 note:* When NetStitch runs inside WSL2 and Burp runs on the Windows host, either enable WSL2 **mirrored networking** (preserving `127.0.0.1` loopback) or explicitly override `--bind` with firewall restriction + bearer token (see `FR-8`).
- **Runtime:**
  - Python ≥ 3.11 (core CLI/daemon; zero Java dependency).
  - Java **17 bytecode target** (`--release 17`, buildable with JDK 17 or JDK 21) for `burp-ext`, ensuring compatibility with Burp Suite ≥ 2023.1 (which bundled Java 17) through modern Java 21 Burp releases.
  - Nmap ≥ 7.80 with NSE (accepts XML output version `1.04+`; `7.91+` / XML `1.05` recommended).
  - Burp Suite ≥ 2023.1 (**Community Edition or Professional**, Montoya API `≥ 2023.1`).
  - SQLite ≥ 3.35 (`RETURNING` support, WAL mode).
- **Deployment:** Runs locally on the operator's workstation; no external server dependencies; single SQLite DB file per engagement.

### 2.5 Constraints

- **C1 — Scope discipline (hard safety requirement):** Every target IP, CIDR, hostname, redirect target, and reverse-sync host must pass the operator-declared allowlist (`--scope`, minus `--exclude`) *at use time*—including after DNS resolution—before any packet or request is sent. Empty scope fails closed. Out-of-scope discoveries are recorded as `out_of_scope_seen` events and never probed. *(Intentional hostname-to-IP fallback: in `check_target()`, a hostname not listed as a domain rule is permitted if **every** resolved IP falls inside an allowlisted IP/CIDR and zero match `--exclude`; strict `FR-12` vhost replay additionally enforces explicit domain matching pre-DNS via `is_host_explicitly_allowed()`. For CIDR scan targets overlapping an exclude rule, `run_nmap_scan()` passes `--exclude` explicitly to Nmap.)*
- **C2 — Noise budget:** Global concurrency cap and per-IP rate limit apply to **all** NetStitch-generated network and HTTP traffic—both `probe/` (default: ≤ 8 concurrent probes, ≥ 100 ms inter-request delay per IP) and Nmap (via controlled `--max-rate` / `--scan-delay` / `-T` defaults)—and are operator-overridable.
- **C3 — Burp as cockpit:** All HTTP handoff traffic must flow through Burp's Montoya HTTP API (`api.http().sendRequest()`) so it respects Burp session rules/upstream proxies, appears in **Burp Logger**, and is added to the **Target Site Map** via `api.siteMap().add()`. *(Note: Montoya `sendRequest()` does not natively populate Proxy → HTTP History.)* NetStitch's own HTTP/raw-TLS client in `probe/` is permitted **only** for pre-handoff active fingerprinting (`FR-10`) and SNI-aware vhost differential probing (`FR-12`).
- **C4 — Idempotency & refresh semantics:**
  - *Graph/handoff deduplication:* Re-running any command shall never duplicate graph rows or emit duplicate handoffs for an unchanged `(host, port, vhost, path)` tuple.
  - *Refresh/watch:* Explicit re-probing is permitted under `watch`, `--reprobe`, or TTL expiry to detect `gone_port`, `gone_endpoint`, and `service_version_changed` events (`FR-14`, `FR-15`).
- **C5 — No licensing entanglement:** NetStitch itself is MIT/Apache-2.0. The extension shall use only the public Montoya API (no Burp internals) and v1 core features shall work on **Burp Suite Community Edition** (Active Scan delegation remains optional for Pro users).

---

## 3. Functional Requirements

Priority codes:
- **P1** = MVP ship-blocking (**Phase 1**)
- **P2** = Core differentiator (**Phase 2**)
- **P3** = Advanced workflows & roadmap (**Phase 3**)

Every requirement includes an identifier, priority/phase, statement, dependencies, and verifiable acceptance criteria.

### 3.1 Discovery — Network Lane

#### FR-1 (P1 · Phase 1) — Nmap Execution Wrapper
The system shall invoke Nmap via subprocess (never shell-interpolated) with a controlled, logged argument set and `--` separator before target specs:
- Default MVP profile (`standard`): `-Pn -sV --open -oX -`, NSE scripts `ssl-cert,http-title,http-headers,http-methods` (with safe defaults: `http-methods.test-all=false`), configurable port profile (`-p` / `--top-ports`), `--script-timeout`, and rate flags derived from `C2` (`--max-rate`, `--scan-delay`, `-T`).
- Optional asymmetry profile (`full_state`, for `FR-11`): omits `--open` so `filtered` and `closed` ports with `reason` attributes are emitted.
- Streams XML from stdout, enforces a configurable wall-clock timeout, validates targets against `C1` and hostname/port syntax rules (rejecting leading `-`), records full argv/profile/scope in the `scan` table, and fails loudly (non-zero exit, stderr tail) on bad exit or non-XML output.

> **Acceptance:** A `standard` run against a two-host lab produces parsed results in < 2 min; a simulated Nmap failure exits non-zero with stderr excerpt; target input `-iL /etc/passwd` is rejected before subprocess launch; full argv, profile, and port spec are persisted in `scan`.

#### FR-2 (P1 · Phase 1) — XML Ingestion & SAN Salvage
The parser shall safely parse Nmap XML (`xmloutputversion` **1.04+**) using hardened XML settings (`defusedxml` / DTD & entity expansion disabled) into normalized Host/Port/Observation records capturing: address (IPv4/IPv6), MAC/vendor, hostnames, port state & reason, service name, `tunnel` attribute (e.g., `ssl`), product/version, ostype, and CPE. It shall salvage Subject Alternative Names (DNS SANs, IP SANs, and CN fallback when SANs are absent) from **`ssl-cert`** script output—supporting both structured `<table/elem>` XML nodes and flat `output="..."` text. *(Note: `ssl-enum-ciphers` is not queried for SANs.)*

> **Acceptance:** Fixture XMLs from both Nmap 7.80 (`1.04`) and 7.94+ (`1.05`) with `ssl-cert` SANs `DNS:api.example.com, DNS:*.dev.example.com, IP Address:10.0.0.5` parse cleanly (wildcards flagged `is_wildcard=1`, not expanded); malformed XML raises a typed `ParseError`; an XML bomb/XXE fixture is rejected without entity expansion.

#### FR-3 (P1 · Phase 1) — Scheme Guessing
For each open port (and, under `FR-11`, explicitly selected filtered-port candidates), the system shall assign `guess_scheme` (`http`, `https`, or `null`) in order of precedence:
1. Nmap service metadata inspecting **both** `tunnel="ssl"` + service name (e.g., `name="http" tunnel="ssl"` or `ssl/http` → `https`; `http` / `http-proxy` → `http`; non-web services like `ssh` → `null`).
2. A curated **`port → scheme` map** (configurable via TOML; e.g., `80 → http`, `443 → https`, `2375 → http`, `2376 → https`, `8500 → http`, `9200 → http`, `10250 → https`).

> **Acceptance:** `name="http" tunnel="ssl"` on `8443` → `https`; unknown service on `9200` → `http`; unknown service on `10250` → `https`; `ssh` on `22` → `null`.

#### FR-4 (P2 · Phase 2) — Reverse Sync (Burp → Nmap)
When the Burp extension observes a host not yet present in the asset graph (via `Host` header, TLS SNI, or redirect `Location`), it shall submit the observation to the bridge via `POST /observe` (authenticated, `FR-8`). After strict hostname/port validation and `C1` allowlist check:
- **In-scope:** the bridge deduplicates in-flight/already-observed targets and enqueues a single targeted Nmap run (`-Pn -p <validated ports> --script http-title -- <host>`).
- **Out-of-scope:** the bridge records an `out_of_scope_seen` event (and `scope_check` denied entry) and emits **zero** network traffic.

> **Acceptance:** Browsing to an unscoped-but-allowed host in Burp (including triggering 10 concurrent requests to it) causes exactly one targeted Nmap run and a graph row within 60 s; an out-of-scope host records `out_of_scope_seen` with zero packets sent; a spoofed `Location: --script=evil` header is rejected.

---

### 3.2 Asset Graph — Shared State

#### FR-5 (P1 · Phase 1) — Persistent Asset Graph
All entities defined in §6 and Appendix A (`scan`, `host`, `scan_host`, `port`, `scan_port`, `vhost`, `endpoint`, `session`, `handoff`, `asymmetric_finding`, `change`, `scope_check`) shall persist in a single per-engagement SQLite DB (`WAL` mode, `foreign_keys = ON`, schema version table for migrations). Upserts use stable natural keys (`host.addr`, `port(host_id, proto, portid)`, etc.) preserving `first_seen` and updating `last_seen` / mutable attributes in place (`C4`). Nullable uniqueness dimensions use non-null defaults (`""` / sentinel default vhost) so SQLite enforces uniqueness strictly.

> **Acceptance:** Running the same scan twice produces identical row counts in `host`, `port`, `vhost`, `endpoint`, and `handoff`; `first_seen` is unchanged while `last_seen` updates; a changed service version updates `port.version` while preserving `first_seen`; direct-IP endpoints (`vhost=""`) do not duplicate on re-run.

#### FR-6 (P1 · Phase 1) — Handoff Queue & Lease Lifecycle
Every eligible web port/vhost shall generate a handoff row keyed uniquely by `(port_id, url, vhost)` (default `vhost=""`):
- **Phase 1 (no `FR-10` run):** eligible when `port.state == 'open'` and `guess_scheme IS NOT NULL`.
- **Phase 2+ (`FR-10` enabled):** eligible when `verified ∈ {http, https, h2, h2c, ws, wss}` (ports verified `non-http` do **not** generate handoffs unless overridden).

Queue state machine: `pending → leased → acked | failed`, with lease timeout (default `60 s`) automatically returning expired `leased` rows to `pending`. `failed` items are never auto-retried; operators may explicitly run `--retry-failed`.

> **Acceptance:** A `/24` scan with 6 HTTP-ish ports produces exactly 6 `pending` rows; fetching via `GET /pending` transitions them to `leased`; `POST /ack` marks them `acked`; `POST /fail` marks them `failed` with error reason; simulating a consumer crash returns expired `leased` rows to `pending` after the lease timeout; re-running the scan does not duplicate rows.

---

### 3.3 Application Lane — Burp Bridge

#### FR-7 (P1 · Phase 1) — Burp Extension Consumer
The Montoya extension shall poll `GET /pending` every ≤ 5 s (using the configured bearer token). For each leased handoff:
1. Check `C1`/Burp scope semantics (explicit origin-level scope inclusion: `scheme://host:port`, configurable to exact-URL prefix).
2. Construct an `HttpRequest` (applying `vhost` `Host` header when provided) and send it via `api.http().sendRequest()` with **auto-follow redirects disabled** (any redirect target is reported back via `POST /observe` for `C1` validation before follow-up).
3. Add the request/response to Burp's Target Site Map via `api.siteMap().add()`.
4. Call `POST /ack` on success (HTTP response received, regardless of status code) or `POST /fail` with reason on unrecoverable error (e.g., invalid URL, timeout exhaustion).

Bridge downtime is tolerated silently with backoff and backlog drains on recovery. Unloading the extension terminates the poller thread within 2 s.

> **Acceptance:** With bridge running, pending items appear in Burp's Target Site Map (and Logger) within 10 s with accurate status codes; a `302 Location: https://out-of-scope.example/` is **not** followed automatically and is emitted as `out_of_scope_seen`; stopping/restarting the bridge loses no handoffs; extension unload stops polling within 2 s.

#### FR-8 (P1 · Phase 1) — Authenticated Localhost Bridge Server
A loopback-only HTTP/JSON server (default `127.0.0.1:8765`, IPv6 `[::1]` supported) exposing the contract in §5 (`GET /health`, `GET /pending`, `POST /ack`, `POST /fail`, `POST /observe`, `POST /events`).
- Refuses non-loopback binds unless `--allow-remote-bind` is explicitly passed (with warning logged).
- Generates a 256-bit per-run bearer token (written to `--token-file` with `chmod 600`; required on all endpoints except optional `/health` liveness).
- Rejects requests with unexpected `Host` headers (anti-DNS-rebinding) or missing `Content-Type: application/json` on `POST` (anti-CSRF).
- Disjoint leasing guarantees two sequential `GET /pending` calls return non-overlapping sets until ack/fail or lease expiry.

> **Acceptance:** Binding `0.0.0.0` without `--allow-remote-bind` exits non-zero; requests without valid `Authorization: Bearer <token>` return `401`; requests with `Host: evil.com` return `403`; sequential `GET /pending` calls return disjoint IDs until ack/fail or lease expiry.

#### FR-9 (P3 · Phase 3) — Origin-Scoped Session-Aware Handoff
When the operator registers a **named auth profile** ("master request" captured in Burp — supporting cookies, `Authorization: Bearer` JWTs, and custom auth headers) along with an explicit **session scope** (allowlisted origins/domains/SSO group), the extension shall apply that profile to handoff requests **only** when:
1. the target matches the auth profile's declared session scope (never replayed globally to unrelated hosts/ports), and
2. the initial unauthenticated request returned a login redirect (`301`/`302`/`303`/`307`/`308` to a login path) or `401 Unauthorized`.

Auth secrets are kept in memory or encrypted if persisted; they are never logged in plaintext (`NFR-6`).

> **Acceptance:** In a lab with two SSO-sharing app ports inside the declared session scope and a third unrelated app port outside session scope: the second port receives the session credential (cookie or `Bearer` JWT) and returns `200` instead of `302`/`401`; the third unrelated port **never** receives the credential.

---

### 3.4 Probing & Correlation — The Differentiators

#### FR-10 (P2 · Phase 2) — Active Fingerprinting
Before handoff generation (`FR-6`), `probe/` shall classify candidate ports (respecting `C1` and `C2`), accepting self-signed/expired/mismatched TLS certificates during inspection:
- Plaintext HTTP check: `OPTIONS *` (falling back to `HEAD /` then `GET /` on connection drop/reset).
- TLS handshake (capturing certificate SANs/CN and ALPN protocol): resolves `h2` if ALPN negotiates `h2`, otherwise sends `HEAD /` over TLS → `https`.
- Cleartext HTTP/2 prior-knowledge preface → `h2c`.
- Optional WebSocket probe (`Upgrade: websocket` on root or discovered upgrade paths) → `ws` / `wss` *(only when `--probe-ws` is enabled or response advertises Upgrade)*.
- Unrecognized TCP responses → `non-http`.

> **Acceptance:** A lab matrix (`nginx:80`, TLS `nginx:8443`, TLS `h2` server, cleartext `h2c` server, `etcd:2379`, WebSocket echo with `--probe-ws`, plain TCP echo) classifies every target accurately; self-signed TLS cert succeeds; all traffic obeys `C2` rate limits.

#### FR-11 (P2 · Phase 2) — Asymmetric-State Detection
Using scans run under the `full_state` profile (no `--open`, `FR-1`), the system shall compare Nmap `state`/`reason` against observed application behavior and record `asymmetric_finding` rows for divergences:
- **(a) `ASYM_FILTERED`:** Nmap reported `filtered` (for ports selected by the bounded filtered-probe policy: operator-specified `--probe-filtered` list or curated web ports), yet active probing received a valid HTTP/TLS response.
- **(b) `ASYM_OPEN_DROP`:** Nmap reported `open`, yet application-layer probing received connection reset/refusal/timeout consistently across retries.
- **(c) `ASYM_REASON_DIFF`:** Comparing two scan passes or imported scan XMLs (e.g., `-sS` vs. `-sT`, or two vantage points) covering the same `(host, port)`, the `filtered` reason changed (e.g., `no-response` vs. `admin-prohibited`).

> **Acceptance:** A lab firewall rule dropping Nmap's probe string while permitting real HTTP triggers `ASYM_FILTERED` with both observations attached as evidence; comparing two fixture XMLs with conflicting filtered reasons for the same port emits `ASYM_REASON_DIFF`.

#### FR-12 (P2 · Phase 2) — Vhost Seeding & SNI-Aware Replay
Candidate vhosts sourced from `ssl-cert` SANs, PTR/rDNS, and Burp-observed `Host` headers (wildcards skipped; **no wordlist brute-forcing** per §1.4) shall be stored per port and replayed via `probe/` (raw TLS with matching SNI + `Host` header, per `C3` exemption) against open web ports on that IP (capped at default `50` candidates/port, configurable).
- **Scope rule:** Default strict mode replays only candidates matching `C1`; optional `--allow-host-header-on-scoped-ip` allows sending an out-of-scope `Host` header strictly to an *in-scope IP*.
- **Material-difference check:** Double-fetch the default vhost baseline to identify dynamic fields (date/etag/request-id/volatile body lines); create a distinct `vhost` + `endpoint` only when normalized status, length delta, or structural digest differs beyond configurable tolerance. Discovered distinct vhosts are queued for Burp handoff (`FR-6`).

> **Acceptance:** A lab with two name-based vhosts on `8443` known only via TLS SAN yields both vhosts with distinct endpoint sets; a server returning a dynamic timestamp/UUID on every response does **not** produce false-positive vhosts.

#### FR-13 (P3 · Phase 3) — Provenance on Every Artifact
Every `endpoint` row, `asymmetric_finding`, and report entry shall resolve its full provenance chain: `host → port → service (product/version) → vhost → endpoint`. CLI `--json` output, Markdown reports, and an optional read-only `GET /provenance` bridge query shall expose it.

> **Acceptance:** Querying any endpoint via CLI `--json` returns non-null `product`/`version` when supplied by Nmap; every finding in the generated report renders the full provenance chain.

---

### 3.5 Change Detection & Reporting

#### FR-14 (P2 · Phase 2) — Scan-Scope-Aware Diff Engine
`netstitch diff` shall compare two scans (or a time window `--since`) and emit append-only, snapshot-deduplicated `change` events: `new_host`, `gone_host`, `new_port`, `gone_port`, `new_endpoint`, `gone_endpoint`, `service_version_changed`, `new_vhost`, `asymmetric_finding`, `out_of_scope_seen`.
- **Scan-scope awareness:** `gone_host` / `gone_port` are emitted **only** for targets/ports actually included in the later scan's declared scope and port spec (partial targeted scans shall not report unscanned ports as gone).

> **Acceptance:** Removing a service between two matching scans yields `gone_port` with `host:port` and prior version; running a targeted `-p 80` follow-up scan does **not** mark port `443` as `gone_port`; re-running `diff` on the same scan pair produces zero duplicate `change` rows.

#### FR-15 (P3 · Phase 3) — Continuous Mode (`watch`)
`netstitch watch` shall re-run `scan → probe → diff` headlessly either on a configurable interval (daemon loop) or via `--once` (cron/systemd friendly), enforcing `C4` deduplication, explicit re-probing, a single-instance PID/lockfile (preventing overlapping runs), graceful `SIGTERM`/`SIGINT` shutdown, and configurable retention pruning of raw observation rows to stay within `NFR-2` (`≤ 500 MB` over 2 weeks).

> **Acceptance:** A 6-hour lab run adding one service mid-way emits exactly one `new_port` event; launching a second `watch` instance against the same DB exits cleanly with a lock-held message; `SIGTERM` finishes or rolls back the active transaction leaving a consistent DB.

#### FR-16 (P1 · Phase 1 core / P3 HTML) — Reporting
- **P1 (Phase 1 — MVP core):** `netstitch report` renders deterministic Markdown (sorted consistently via `ORDER BY`) containing scope statement, host/port inventory, scheme/verification status, handoff summary, and available sections. P2/P3 sections (vhosts, asymmetric findings, change timeline, provenance chains, oplog excerpt) render when data exists or display *"Not run in this engagement."*
- **P3 (Phase 3 — optional):** Optional HTML rendering flag (`--format html`).

> **Acceptance:** Regenerating the Markdown report from the same DB is byte-identical modulo the generation timestamp.

---

### 3.6 Safety & Operator Control

#### FR-17 (P1 · Phase 1) — Use-Time Scope Allowlist Enforcement
All network, Nmap, probe, vhost replay, reverse-sync, and Burp handoff actions shall validate targets against `--scope` (minus optional `--exclude`) **at use time**, recording a `scope_check` row (Invariant I-3):
- Empty `--scope` fails closed (refuses to run).
- Supports IPv4/IPv6 CIDRs, single IPs, exact domains, and wildcard domains (`*.example.com` matches subdomains; clarify apex explicitly via `example.com`).
- Normalizes IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` → `127.0.0.1`).
- **Post-DNS IP validation:** resolves hostnames and validates the resulting IP before connecting (blocking DNS rebinding to loopback, link-local metadata `169.254.169.254`, or out-of-scope RFC1918).
- Validates redirect `Location` targets before following.

> **Acceptance:** Unit/safety tests prove zero egress to out-of-scope or excluded addresses across every module, including IPv4-mapped IPv6, DNS rebinding fixtures, and redirect targets; empty `--scope` exits non-zero.

#### FR-18 (P1 · Phase 1) — Traffic Governance & Dry Run
Global concurrency (`≤ 8`), per-IP request rate (`≥ 100 ms` delay, keyed by **resolved IP** so multiple vhosts on one host share one bucket), jitter, and matching Nmap rate flags are configurable via TOML + CLI. `--dry-run` prints the exact planned Nmap argv and probe list (with scope-check results) and emits **zero** packets.

> **Acceptance:** A 200-port probe run at defaults produces ≤ 8 simultaneous connections and no resolved IP receives > 1 req / 100 ms; `--dry-run` sends zero packets and exits `0`.

#### FR-19 (P2 · Phase 2) — Redacted Operator Log
Every CLI command, Nmap argv, handoff state transition, reverse-sync trigger, and scope decision is appended to a UTC-timestamped JSONL oplog (`chmod 600`), sufficient to reconstruct the engagement. Cookies, `Authorization` headers, JWTs, and bridge bearer tokens are **redacted** prior to write (`NFR-6`).

> **Acceptance:** Running a workflow containing a test `Bearer` token and bridge token produces valid JSONL entries with UTC timestamps and zero plaintext occurrences of either secret.

---

### 3.7 Explicitly Excluded (v1)
Recon beyond Nmap (`subfinder`/`amass`), exploit execution, credentialed brute force, wordlist-based vhost brute forcing, scanner engines (delegate to Nuclei / Burp Pro), multi-user/multi-tenant operation, remote server deployment.

---

## 4. Non-Functional Requirements

| ID | Category | Requirement |
| :--- | :--- | :--- |
| **NFR-1** | Performance | Parse 10k-port XML in < 5 s; upsert 1k hosts / 50k ports in < 60 s; bridge `GET /pending` turnaround < 200 ms. |
| **NFR-2** | Footprint | Idle daemon < 80 MB RSS; DB ≤ 500 MB for a 2-week continuous engagement (HTTP response bodies truncated/hashed—not stored verbatim). |
| **NFR-3** | Reliability | Bridge or Burp outage never corrupts graph state; all writes transactional (`WAL`); mid-scan crash leaves a consistent DB. |
| **NFR-4** | Operability | All commands usable non-interactively; `--json` supported on all CLI commands (emitting NDJSON lines on streaming `serve`/`watch`). |
| **NFR-5** | Testability | `scope`, `nmap`, `graph`, `diff`, and `probe` (via mocked sockets/TLS) testable with zero network/Nmap/Burp required; ≥ 80% line coverage on `graph/`, `nmap/`, `probe/`; **≥ 95%** on `scope/`. |
| **NFR-6** | Security of tool | Loopback-only bridge default + 256-bit bearer token + strict `Host`/`Content-Type` checks; `chmod 600` on DB, `-wal`, `-shm`, token file, oplog, and Markdown/HTML reports; hardened XML parsing (`defusedxml`); no secrets logged plaintext (FR-9 tokens memory-only or encrypted at rest). |
| **NFR-7** | Portability | Core (everything except `burp-ext`) runs on Linux/macOS without Java. |
| **NFR-8** | Maintainability | Discovery uses a normalized adapter interface so alternative engines (e.g., Masscan for fast port sweeps, noting reduced service/SAN capability) can plug in alongside `nmap/` without modifying `graph/`, `bridge/`, or `diff/`. |

---

## 5. External Interfaces

### 5.1 System Interfaces

| Interface | Direction | Specification |
| :--- | :--- | :--- |
| **Nmap CLI** | outbound | subprocess (no shell, `--` separator); `-oX -`; XML `1.04+` accepted (`1.05` recommended) |
| **Asset graph** | internal | SQLite ≥ 3.35; WAL; `foreign_keys = ON`; schema v1 in [Appendix A](#appendix-a-sqlite-schema-v1-ddl); migrations via `schema_version` |
| **Montoya API** | outbound | `scope().includeInScope`, `http().sendRequest`, `siteMap().add`, `logging()`; min API `2023.1`; Java 17 bytecode; **Community & Pro** supported |
| **CLI** | user | `netstitch {scan \| probe \| serve \| diff \| watch \| report}`; common flags: `--db`, `--scope`, `--exclude`, `--concurrency`, `--rate`, `--dry-run`, `--json`, `--reprobe`, `--retry-failed`, `--once`, `--token-file`, `--allow-remote-bind` |
| **Config file** | user | TOML: `scope`, `exclude`, `rate_limits`, `nmap_profile`, `port_scheme_map`, `bridge_bind`, `bridge_port`, `lease_seconds`, `vhost_candidate_cap`, `session_scopes`, `retention_days` *(no wordlist fuzzing paths)* |

### 5.2 Bridge HTTP API Contract (Default `http://127.0.0.1:8765`)

All endpoints except `/health` require `Authorization: Bearer <token>`. All `POST` endpoints require `Content-Type: application/json`. Invalid `Host` header → `403`. Unauthorized → `401`.

| Method & Path | Request Body | Success Response | Behavior |
| :--- | :--- | :--- | :--- |
| `GET /health` | — | `200 {"status":"ok","schema_version":1}` | Liveness check (no auth/sensitive data) |
| `GET /pending?limit=50` | — | `200 {"lease_seconds":60,"items":[{"id":1,"port_id":10,"url":"https://10.0.0.5:8443/","vhost":"api.example.com","scheme":"https","origin_scope":"https://api.example.com:8443"}]}` | Atomically leases up to `limit` (max 50) `pending` items → `leased` |
| `POST /ack` | `{"ids":[1,2]}` | `200 {"acked":2}` | Marks `leased` items → `acked` |
| `POST /fail` | `{"items":[{"id":3,"reason":"timeout"}]}` | `200 {"failed":1}` | Marks `leased` items → `failed` (never auto-retried) |
| `POST /observe` | `{"host":"app2.example.com","ports":[8443],"source":"redirect","via_url":"https://10.0.0.5:8443/"}` | `202 {"action":"enqueued"\|"deduped"\|"out_of_scope"}` | Validates input + `C1`; enqueues `FR-4` Nmap run or records `out_of_scope_seen` |
| `POST /events` | `{"kind":"out_of_scope_seen","subject":"https://evil.example/","detail":"302 redirect"}` | `201 {"recorded":true}` | Records Burp-side audit/change events |
| `GET /provenance?endpoint_id=42` *(P3)* | — | `200 {"chain":{...}}` | Returns full `host → port → service → vhost → endpoint` JSON |

---

## 6. Data Model Summary & Invariants

Full executable DDL is provided in [Appendix A](#appendix-a-sqlite-schema-v1-ddl). Core tables:

- **`scan(id, started_at, finished_at, profile, port_spec, scope_json, exclude_json, argv_json, exit_code, stderr_tail)`** — immutable record of each scan invocation.
- **`host(id, addr, first_seen, last_seen, mac, vendor, ostype)`** — natural unique key: `addr`.
- **`scan_host(scan_id, host_id, hostname, status)`** — per-scan observation linking `scan` and `host`.
- **`port(id, host_id, proto, portid, state, reason, service_name, tunnel, product, version, cpe, guess_scheme, verified, first_seen, last_seen)`** — unique `(host_id, proto, portid)`.
- **`scan_port(scan_id, port_id, state, reason, service_name, version)`** — per-scan snapshot for `FR-11(c)` & `FR-14` diffing.
- **`vhost(id, port_id, name, source, is_wildcard, first_seen, last_seen)`** — unique `(port_id, name)`; `source ∈ {'default','san','ptr','host-header'}`. Default sentinel row `name=""` avoids SQLite `NULL` uniqueness issues.
- **`endpoint(id, port_id, vhost_id, method, path, status_code, digest, first_seen, last_seen)`** — unique `(port_id, vhost_id, method, path)` (`vhost_id` `NOT NULL`).
- **`session(id, name, scope_json, header_names_json, created_at, expires_at)`** — metadata only; secret values stored in memory or encrypted blob (never plaintext).
- **`handoff(id, port_id, url, vhost, state, lease_until, error_reason, created_at, updated_at)`** — unique `(port_id, url, vhost)` (`vhost` `NOT NULL DEFAULT ''`); state machine `pending → leased → acked | failed`.
- **`asymmetric_finding(id, host_id, port_id, kind, evidence_json, detected_at)`** — `kind ∈ {'ASYM_FILTERED','ASYM_OPEN_DROP','ASYM_REASON_DIFF'}`.
- **`change(id, dedup_key, scan_id, kind, subject, detail_json, detected_at)`** — append-only; unique `dedup_key` prevents duplicate events on re-diff.
- **`scope_check(id, action, target, resolved_ip, allowed, rule_matched, checked_at)`** — audit proof for every egress attempt.

**Binding Invariants:**
- **I-1:** No `handoff` exists without a valid `port_id` foreign key.
- **I-2:** No `endpoint` exists without valid `port_id` and `vhost_id` foreign keys.
- **I-3:** Every egress action (Nmap, probe, vhost replay, reverse-sync, handoff) has a passing `scope_check` row recorded prior to traffic.
- **I-4:** No cookie, JWT, `Authorization` value, or bridge bearer token ever appears unredacted in `oplog`, `scan`, `change`, or reports.

---

## 7. Traceability Matrix & Verification Plan

### 7.1 Requirement Traceability Matrix

| Phase | FR / NFR Set | Exit Criteria |
| :--- | :--- | :--- |
| **P0 (wk 1–2)** — Foundation | `FR-2`, `FR-5`, `FR-17` (core), `NFR-3`, `NFR-5` | Schema v1 + migrations, `scope` matcher (≥ 95% cov), XML parser (`1.04`/`1.05` + `defusedxml`), idempotent upserts green |
| **P1 — MVP (wk 3–5)** | `FR-1`, `FR-2`, `FR-3`, `FR-5`, `FR-6`, `FR-7`, `FR-8`, `FR-16` (MD), `FR-17`, `FR-18` | From a single `/24` target and one Burp instance (Community or Pro), all HTTP-capable services appear in Burp's Target Site Map & Scope in one command chain (`scan → serve`), with zero duplicate requests on re-run and zero scope violations |
| **P2 (wk 6–8)** — Differentiators | `FR-4`, `FR-10`, `FR-11`, `FR-12`, `FR-14`, `FR-19` | Active fingerprinting matrix, reverse-sync dedup/scope, `ASYM_FILTERED`/`ASYM_REASON_DIFF`, SAN vhost replay (noise-normalized), scan-scope-aware diff, redacted JSONL oplog |
| **P3 (wk 9+)** — Advanced | `FR-9`, `FR-13`, `FR-15`, `FR-16` (HTML opt.) | Origin-scoped session replay (cookie + JWT), full provenance chains, locked/headless `watch` mode with retention pruning |

### 7.2 Verification Levels

| Level | What | Method |
| :--- | :--- | :--- |
| **Unit** | XML parser (`1.04`/`1.05`, XXE), `ssl-cert` SAN salvage, upsert idempotency, `NULL`/sentinel uniqueness, scope matcher (IPv6, DNS rebinding, `--exclude`), lease expiry, digest normalization | `pytest` with fixture XMLs & in-memory SQLite; property test: `parse → normalize → upsert` is idempotent |
| **Integration** | `scan → graph → bridge` loop, reverse-sync dedup, auth/CSRF/Host-header rejection, concurrent SQLite WAL writers | Docker lab (`nginx`, TLS `h2`, cleartext `h2c`, `ws` echo, plain TCP decoy, firewall asymmetry rule) scripted end-to-end |
| **System** | Burp extension behavior (`FR-7`, `FR-9`, unload ≤ 2 s, redirect blocking) | Manual acceptance checklist on Burp Community Edition; optional headless CI on Burp **Pro** (requires Pro license key) |
| **Safety** | `C1`/`C2` enforcement, argv injection rejection, secret redaction (`I-4`) | Static checks + runtime tests proving zero egress to non-allowlisted/excluded targets and rate-limit measurement under load |
| **Acceptance** | Tier-1 MVP demo | Single `/24` lab (`scan → serve`) populates Burp Site Map & Scope with zero manual steps |

---

## 8. Risks & Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Montoya API limits (no SNI override on `httpRequestFromUrl`; no Proxy HTTP History write) | Incomplete vhost replay; operator expectation mismatch | Raw-TLS/SNI fallback in `probe/` (`FR-12`); clarify `C3` targets **Logger + Site Map** |
| Burp 2023.1 Java 17 vs. Java 21 bytecode | Extension fails to load | Compile `burp-ext` targeting `--release 17` |
| Cross-origin session replay (`FR-9`) | Credential/JWT leakage to unrelated ports/hosts | Mandatory explicit session-scope allowlist per auth profile; never replay globally |
| Localhost bridge CSRF / DNS rebinding | Unauthorized `POST /ack` or triggered `FR-4` Nmap scan | Per-run 256-bit bearer token, strict `Host` check, `Content-Type: application/json` check |
| DNS rebinding / redirect scope bypass | Legal/ethical violation | `FR-17` post-DNS IP check + disabled auto-redirect follow in `FR-7` + `out_of_scope_seen` event |
| WSL2 NAT blocking `127.0.0.1` to Windows Burp | Bridge unreachable on Windows hosts | Document WSL2 mirrored networking mode & safe `--bind` override |
| Aggressive Nmap/probe rates on fragile hosts | Service outage / SOC alert | `C2` applies to *both* Nmap and `probe/`; `--dry-run`; per-IP bucketing |
| SQLite write contention (bridge + probe + watch) | Lock errors / latency | WAL mode + `busy_timeout` + single-writer repo actor + lockfile for `watch` |
| Scope creep into "build a scanner" | Project collapse | Binding axiom (§1.3) + exclusion list (§3.7) |

---

## 9. Delivery Plan

| Phase | Timeline | Contents | Exit Criteria |
| :--- | :--- | :--- | :--- |
| **P0** | wk 1–2 | Schema v1, migrations, `scope` matcher, XML parser (`1.04`/`1.05`), repo, fixtures | `NFR-5` unit & safety tests green |
| **P1 — MVP** | wk 3–5 | `FR-1` Nmap wrapper, `FR-3` scheme guesser, `FR-6`/`FR-8` bridge+leases+auth, `FR-7` Burp ext, `FR-16` core MD report, `FR-18` rate/dry-run | Phase 1 MVP acceptance (§7.1) |
| **P2** | wk 6–8 | `FR-4` reverse sync, `FR-10` active fingerprinting, `FR-11` asymmetry, `FR-12` vhost replay, `FR-14` scope-aware diff, `FR-19` oplog | Phase 2 integration & Docker lab tests green |
| **P3** | wk 9+ | `FR-9` origin-scoped sessions, `FR-13` provenance API/UI, `FR-15` `watch` mode + pruning, optional HTML report | Phase 3 acceptance green |

---

## 10. Decisions (Resolved for v0.4 / v1.0 Baseline)

All pre-freeze decisions are resolved and match the CI-verified implementation:

1. **Extension transport:** **Authenticated localhost HTTP/JSON bridge** (`FR-8`) with `leased` state, 256-bit bearer token, anti-CSRF/DNS-rebinding checks, and `FR-4` reverse sync.
2. **Session source (`FR-9`):** **Named auth profile / "master request" with explicit origin scope** (`src/netstitch/session.py` and `burp-ext/.../SessionProfile.java` via `NETSTITCH_SESSION_FILE`), keeping secrets in memory only and supporting cookies, `Authorization: Bearer` JWTs, and custom auth headers.
3. **Default Nmap port set & rate flags (`FR-1`):** `--top-ports 1000 --max-rate 100 -T3 --script-timeout 15s --scan-delay 100ms` (overridable via CLI/TOML).
4. **Minimum runtime baseline (§2.4):** **Nmap ≥ 7.80 (XML `1.04+`)**, **Python ≥ 3.11**, and **Burp ≥ 2023.1 (Java 17 bytecode, Montoya API `2023.1`)**.
5. **Filtered-port re-probe policy (`FR-11`):** Default probes *only* filtered ports present in the curated web-port map (overridable via `--probe-filtered`).

---

## Appendix A: SQLite Schema v1 (DDL)

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    profile      TEXT NOT NULL,           -- 'standard' | 'full_state' | 'reverse_sync'
    port_spec    TEXT NOT NULL,           -- e.g. 'top-1000' or '80,443,8443'
    scope_json   TEXT NOT NULL,
    exclude_json TEXT NOT NULL,
    argv_json    TEXT NOT NULL,
    exit_code    INTEGER,
    stderr_tail  TEXT
);

CREATE TABLE IF NOT EXISTS host (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    addr       TEXT NOT NULL UNIQUE,      -- normalized IPv4 or IPv6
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
    proto        TEXT NOT NULL,           -- 'tcp' | 'udp'
    portid       INTEGER NOT NULL CHECK (portid BETWEEN 1 AND 65535),
    state        TEXT NOT NULL,           -- 'open' | 'filtered' | 'closed'
    reason       TEXT,
    service_name TEXT,
    tunnel       TEXT,                    -- e.g. 'ssl'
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
    name        TEXT NOT NULL DEFAULT '', -- '' = default / direct-IP sentinel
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
    digest      TEXT,                     -- normalized structural hash (no raw body)
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE (port_id, vhost_id, method, path)
);

CREATE TABLE IF NOT EXISTS session (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL UNIQUE,
    scope_json        TEXT NOT NULL,      -- explicit allowlisted origins/SSO group
    header_names_json TEXT NOT NULL,      -- names only; values in memory/encrypted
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
    action       TEXT NOT NULL,           -- 'nmap'|'probe'|'vhost'|'reverse_sync'|'handoff'
    target       TEXT NOT NULL,
    resolved_ip  TEXT,
    allowed      INTEGER NOT NULL CHECK (allowed IN (0,1)),
    rule_matched TEXT,
    checked_at   TEXT NOT NULL
);
```
