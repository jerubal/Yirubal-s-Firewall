# NetStitch Burp Extension (`burp-ext`)

Java **17 bytecode** Burp Suite extension using only the public **Montoya API (`2023.1`)** (`C5`). Works with both **Burp Suite Community Edition** and **Professional**.

## Build

Requires JDK 17+ (or JDK 21 targeting `--release 17`) and Gradle:

```bash
cd burp-ext
gradle build
```

Load the compiled JAR (`build/libs/netstitch-burp-ext-0.1.0-alpha.jar`) via **Extensions → Installed → Add** in Burp Suite.

## Configuration

Set via environment variables or JVM system properties before launching Burp:
- `NETSTITCH_BRIDGE_URL` / `-Dnetstitch.bridge.url` (default: `http://127.0.0.1:8765`)
- `NETSTITCH_TOKEN_FILE` / `-Dnetstitch.token.file` (default: `netstitch.bridge.token`)
- `NETSTITCH_TOKEN` / `-Dnetstitch.token` (optional direct bearer token override)
- `NETSTITCH_SESSION_FILE` / `-Dnetstitch.session.file` (optional `FR-9` mode-`0600` JSON auth profile with `name`, `origin_scope`, and `headers`; secrets remain in memory and are never logged)

## WSL2 Note

When running `netstitch serve` inside WSL2 and Burp on Windows:
1. Prefer enabling WSL2 **mirrored networking** in `.wslconfig` (`networkingMode=mirrored`) so `127.0.0.1:8765` remains loopback-only.
2. Otherwise pass `--bind <wsl-ip> --allow-remote-bind` behind a host-only firewall rule and keep the bearer token enabled.

## Behavior (`FR-7`, `C3`)

- Polls `GET /pending` every 5 seconds with bearer token authentication.
- Adds `origin_scope` to Burp's Target Scope (`api.scope().includeInScope`).
- Sends single-hop requests via `api.http().sendRequest(request)` (respecting `Host` override for `vhost` and appearing in **Logger** and **Target Site Map** via `api.siteMap().add()`).
- Never blindly follows `3xx` redirects: reports redirect targets back via `POST /observe` for `C1` scope enforcement.
- Stops the poller within 2 seconds on extension unload and deregisters the suite tab cleanly.
- Registers a themed **NetStitch** UI tab (`api.userInterface().registerSuiteTab`) displaying bridge state (`CONNECTED` / `OFFLINE` / `PAUSED` / `NO TOKEN`), Pause/Resume toggle, handoff/redirect/session-replay counters, bounded recent activity log, and live **Load/Clear FR-9 Session JSON** controls (metadata only — secrets stay in memory and are never rendered or logged).
