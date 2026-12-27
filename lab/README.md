# NetStitch Isolated Verification Lab (`§7.2`)

An isolated (`internal: true`, `172.30.0.0/24`) Docker Compose lab matching SRS v0.4 §7.2:

| Container | IP | Port | Purpose |
| :--- | :--- | ---: | :--- |
| `web-http` | `172.30.0.10` | `80` | Plaintext HTTP (`nginx`) |
| `web-tls` | `172.30.0.20` | `8443` | TLS + HTTP/2 (`h2` ALPN) + self-signed cert with SANs `api.lab.local`, `admin.lab.local`, `*.dev.lab.local` |
| `decoy-tcp` | `172.30.0.30` | `9999` | Plain TCP echo (`non-http`) |
| `ws-echo` | `172.30.0.31` | `8081` | WebSocket `101` upgrade (`ws` with `--probe-ws`) |
| `h2c-server` | `172.30.0.32` | `8082` | Cleartext HTTP/2 prior-knowledge (`h2c`) |

## Run End-to-End Verification

```bash
cd lab
docker compose up -d

# Run scoped Nmap discovery inside the isolated lab network
docker compose run --rm netstitch scan \
  --db /out/lab.db \
  --scope 172.30.0.0/24 \
  --ports 80,8081,8082,8443,9999 \
  172.30.0.10 172.30.0.20 172.30.0.30 172.30.0.31 172.30.0.32

# Run active fingerprinting + vhost replay (note: --allow-host-header-on-scoped-ip
# replays SAN Host headers directly against the isolated lab IP without external DNS)
docker compose run --rm netstitch probe \
  --db /out/lab.db \
  --scope 172.30.0.0/24 \
  --allow-host-header-on-scoped-ip \
  --probe-ws

# Render deterministic Markdown and HTML reports
docker compose run --rm netstitch report --db /out/lab.db --format markdown --out /out/report.md
docker compose run --rm netstitch report --db /out/lab.db --format html --out /out/report.html

# Tear down
docker compose down -v
```
