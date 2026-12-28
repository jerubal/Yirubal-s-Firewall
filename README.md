# NetStitch

[![CI](https://github.com/jerubal/Yirubal-s-Firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/jerubal/Yirubal-s-Firewall/actions/workflows/ci.yml)

Unified Network–Web Attack Surface Stitching Tool — implementing the finalized [NetStitch_SRS_v0.4.md](./NetStitch_SRS_v0.4.md) (`v0.3.0`).

> *Repository naming note:* This project's GitHub repository is named `Yirubal-s-Firewall`; the tool, Python package, CLI binary (`netstitch`), and Burp extension are branded **NetStitch**.

> **Authorization Notice:** Only run NetStitch against networks and hosts you **own** or have **explicit written permission** to test. Scope enforcement (`C1`) is fail-closed: NetStitch refuses to send packets without an explicit `--scope` allowlist.

---

## Requirements

| Component | Required? | Notes |
| :--- | :---: | :--- |
| **Python `≥ 3.11`** | **Yes** | Bundles SQLite `≥ 3.35` (WAL mode, no DB server needed) |
| **Nmap `≥ 7.80`** (with NSE) | **Yes** *(for `scan`, `watch`, reverse sync)* | `7.91+` recommended; on Windows install via `winget install Insecure.Nmap` (add Npcap for SYN scans) |
| **Burp Suite `≥ 2023.1`** | Optional | Community or Pro; only needed for live Site Map/Scope sync and the **NetStitch** UI tab |
| **Docker** | Optional | Only needed for the containerized runner or isolated practice lab (`lab/`) |

No JDK or Gradle installation is required for end users — prebuilt JARs are published on the [Releases](https://github.com/jerubal/Yirubal-s-Firewall/releases) page.

---

## Installation

### Option 1: Prebuilt Release (Fastest for End Users)
Download the latest release files from https://github.com/jerubal/Yirubal-s-Firewall/releases/tag/v0.3.0:

```bash
# Install the Python CLI (wheel requires defusedxml; add cryptography for live TLS SAN extraction)
pip install netstitch-0.3.0-py3-none-any.whl cryptography

# Verify installation
netstitch --version
```
*(Optional: verify file integrity against `SHA256SUMS.txt` from the release page. Note: scanning CIDR targets directly like `192.168.1.0/24` with `--exclude` was added in commit `8d08e89` — use Option 2 below until `v0.3.1` is released.)*

### Option 2: From Source (Developers / Latest `main`)
```bash
git clone https://github.com/jerubal/Yirubal-s-Firewall.git
cd Yirubal-s-Firewall
pip install -e ".[tls]"        # add ",dev" for pytest & coverage tools
netstitch --version
```

*(Windows tip: if `netstitch` is not on your `PATH`, either add `%APPDATA%\Python\Python3xx\Scripts` to your user `PATH`, or replace `netstitch` with `python -m netstitch.cli` in every command below.)*

---

## Step-by-Step Guide: Testing a Network

Replace `192.168.1.0/24` and the example exclusion `192.168.1.1` (e.g., a router/gateway or sensitive host) with your **authorized** target network.

### Step 1 — Preview the Plan (Dry Run, Sends Zero Packets)
Always confirm the exact scope, exclusions, and Nmap command before scanning:

```bash
netstitch scan \
  --db eng.db \
  --scope 192.168.1.0/24 \
  --exclude 192.168.1.1 \
  --dry-run \
  192.168.1.0/24
```
*(On Windows CMD, put the whole command on a single line or use `^` for line continuation.)*

### Step 2 — Run Network Discovery (Nmap → SQLite Asset Graph)
```bash
netstitch scan \
  --db eng.db \
  --scope 192.168.1.0/24 \
  --exclude 192.168.1.1 \
  --oplog eng.oplog.jsonl \
  192.168.1.0/24
```
Useful flags:
- `--ports 80,443,8080,8443` — scan specific web ports for a fast check (default: `top-1000`).
- `--profile full_state` — also retain `filtered` and `closed` ports with reasons (enables `FR-11` asymmetry checks).
- `--max-rate 50` — lower Nmap packet rate for fragile networks (`C2`).
- `--json` — emit machine-readable JSON output.

### Step 3 — Active Fingerprinting & Vhost Replay
Classify discovered HTTP-ish ports (`http`, `https`, `h2`, `h2c`, `ws`, `wss`, `non-http`), check filtered-port asymmetry, and replay discovered `ssl-cert` SAN vhosts with noise normalization:

```bash
netstitch probe \
  --db eng.db \
  --scope 192.168.1.0/24 \
  --exclude 192.168.1.1 \
  --probe-ws \
  --oplog eng.oplog.jsonl
```
*(Optional: add `--allow-host-header-on-scoped-ip` if SAN hostnames have no DNS records on an isolated internal network; explicit `--exclude` rules are still strictly blocked.)*

### Step 4 — Generate Reports (Markdown, HTML, and SARIF 2.1.0)
```bash
netstitch report --db eng.db --format markdown --out report.md
netstitch report --db eng.db --format html     --out report.html
netstitch report --db eng.db --format sarif    --out report.sarif
```
Open `report.html` in any browser for a clean visual overview, or upload `report.sarif` to GitHub Code Scanning / defect trackers.

### Step 5 — Inspect Provenance & Compare Scans
```bash
# View full host -> port -> service -> vhost -> endpoint provenance chains
netstitch provenance --db eng.db

# Run a follow-up scan later, then compare scan 1 vs. scan 2 (scope- and port-spec-aware)
netstitch scan --db eng.db --scope 192.168.1.0/24 --exclude 192.168.1.1 192.168.1.0/24
netstitch diff --db eng.db --before 1 --after 2

# Or query changes by time window
netstitch diff --db eng.db --since 1h
```

### Step 6 — *(Optional)* Connect Burp Suite (Live Scope, Site Map & UI Tab)
1. Start the authenticated localhost bridge in **Terminal 1**:
   ```bash
   netstitch serve \
     --db eng.db \
     --scope 192.168.1.0/24 \
     --exclude 192.168.1.1 \
     --token-file netstitch.bridge.token
   ```
   *(Default bind: `127.0.0.1:8765`, protected by a 256-bit bearer token saved with mode `0600`.)*
2. Set environment variables (or `-D` JVM properties) before launching **Burp Suite** (`≥ 2023.1`, Community or Pro):
   - `NETSTITCH_BRIDGE_URL=http://127.0.0.1:8765`
   - `NETSTITCH_TOKEN_FILE=/full/path/to/netstitch.bridge.token`
   - *(Optional, `FR-9`)* `NETSTITCH_SESSION_FILE=/full/path/to/session.json` — or load it directly inside the **NetStitch** tab.
3. Load `netstitch-burp-ext-0.3.0.jar` in Burp: **Extensions → Installed → Add → Extension type: Java**.
4. Open the **NetStitch** tab in Burp to monitor bridge status (`CONNECTED` / `OFFLINE` / `PAUSED`), handoff counters, redirects, and activity logs. Pending web targets appear in Burp's **Target → Scope** and **Site Map** automatically within seconds.
5. *(WSL2 + Windows Burp):* Enable `networkingMode=mirrored` in `%USERPROFILE%\.wslconfig` so `127.0.0.1:8765` remains loopback-only.

### Step 7 — *(Optional)* Watch Mode & Masscan Fast-Sweep Import
```bash
# Run one headless scan -> diff -> prune cycle (cron / Task Scheduler friendly)
netstitch watch --db eng.db --scope 192.168.1.0/24 --once 192.168.1.0/24

# Import Masscan -oJ JSON/JSONL fast-sweep results (strictly scope-checked per host)
netstitch import-masscan sweep.json --db eng.db --scope 192.168.1.0/24
```

### Step 8 — Safe Localhost Practice Test (Zero External Traffic)
Want to verify everything in 10 seconds with no network risk? Open two terminals:

- **Terminal 1** (temporary local web server):
  ```bash
  python -m http.server 8080 --bind 127.0.0.1
  ```
- **Terminal 2**:
  ```bash
  netstitch scan   --db test.db --scope 127.0.0.1 --ports 8080 127.0.0.1
  netstitch probe  --db test.db --scope 127.0.0.1
  netstitch report --db test.db --format html --out report.html
  ```
Press `Ctrl+C` in Terminal 1 to stop the temporary server, then delete `test.db*` and `report.html`.

### Step 9 — Cleanup Sensitive Engagement Data
When finished with an engagement, remove local artifacts:
```bash
rm -f eng.db eng.db-wal eng.db-shm eng.oplog.jsonl netstitch.bridge.token report.md report.html report.sarif
```

---

## Using a Config File (Optional)

Copy [netstitch.toml.example](./netstitch.toml.example) to `netstitch.toml` (gitignored) and pass `--config netstitch.toml` to avoid repeating `--scope`, `--exclude`, `--db`, and rate limits on every command.

---

## Architecture Overview (`FR-1`–`FR-19`)

- **P0 — Foundation:** `netstitch.models`, `netstitch.scope` (fail-closed IPv4/IPv6 CIDR & domain allowlist/denylist, post-DNS rebinding guard, anti-argv-injection), `netstitch.graph` (SQLite WAL schema v1, Appendix A DDL, migrations, idempotent upserts, sentinel uniqueness, atomic handoff leasing), `netstitch.nmap.parser` (XML `1.04+`/`1.05`, `defusedxml`, `ssl-cert` SAN salvage), `netstitch.nmap.scheme`.
- **P1 — MVP:** `netstitch.config` (TOML loader), `netstitch.nmap.runner` (safe `--` subprocess wrapper, `standard`/`full_state`, `--dry-run`), `netstitch.bridge.server` (loopback HTTP/JSON server, bearer token, anti-CSRF/DNS-rebinding, `/health`, `/pending`, `/ack`, `/fail`, `/observe`, `/events`, `/provenance`), `netstitch.report.markdown`, `netstitch.cli`, and `burp-ext/` (Java 17 bytecode, Montoya API `2023.1`, Community & Pro).
- **P2 — Differentiators:** `netstitch.oplog` (redacted UTC JSONL), `netstitch.probe` (per-IP `TrafficGovernor`, active fingerprinting `http`/`https`/`h2`/`h2c`/`ws`/`wss`/`non-http`, optional `cryptography` DER X.509 SAN extractor, SNI-aware vhost replay with noise normalization & strict exclude precedence), `netstitch.asymmetry` (`ASYM_FILTERED`, `ASYM_OPEN_DROP`, `ASYM_REASON_DIFF`), `netstitch.diff` (scan-scope-aware diffing), `netstitch.bridge.reverse_sync`.
- **P3 — Advanced Workflows:** `netstitch.session` & `burp-ext/.../SessionProfile.java` (origin-scoped named auth profiles / "master request", memory-only secrets), `netstitch.provenance` (full chain resolver + `GET /provenance`), `netstitch.watch` (cross-platform lockfile, graceful shutdown, retention pruning), `netstitch.report.html` (XSS-safe HTML report).
- **v0.2.0 / v0.3.0 Additions:** `netstitch.discovery.masscan` (`NFR-8`), `netstitch.report.sarif` (SARIF 2.1.0), live Docker Lab E2E CI (`lab/verify_e2e.py`), and themed **NetStitch** Burp Suite UI tab (`NetStitchTab.java` / `ExtensionStatus.java`).

---

## Development, CI & Isolated Docker Lab

```bash
# Run full Python test suite with coverage (pytest)
pip install -e ".[dev,tls]"
pytest --cov=netstitch

# Or stdlib-only unittest
python -m unittest discover -s tests -t . -v
```

- Changelog: [CHANGELOG.md](./CHANGELOG.md)
- CI pipeline: [.github/workflows/ci.yml](./.github/workflows/ci.yml) (Python `3.11`–`3.13` + coverage gates, JDK 17 Gradle `9.9.4` + JUnit 5, Docker smoke test, and live Docker lab E2E)
- Release pipeline: [.github/workflows/release.yml](./.github/workflows/release.yml) (publishes wheel, sdist, JAR, and `SHA256SUMS.txt` on `v*` tags)
- Isolated Docker verification lab: [lab/README.md](./lab/README.md) (`172.30.0.0/24` internal network with `nginx` HTTP, TLS/`h2` + SAN vhosts, TCP echo, WebSocket, and `h2c`)
