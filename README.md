# NetStitch

Unified Network–Web Attack Surface Stitching Tool — implementing [NetStitch_SRS_v0.4.md](./NetStitch_SRS_v0.4.md).

## Current Status: P0 Foundation

Implemented modules:
- `netstitch.models` — shared typed data models.
- `netstitch.scope` — fail-closed IPv4/IPv6 CIDR & domain allowlist/denylist engine (`C1` / `FR-17`), post-DNS validation, IPv4-mapped IPv6 normalization, and target/port input validation.
- `netstitch.graph` — SQLite WAL asset graph (`FR-5`, Appendix A DDL), migrations, idempotent upserts, sentinel uniqueness, handoff leasing (`FR-6`), and audit invariants (`I-1`–`I-3`).
- `netstitch.nmap` — safe Nmap XML `1.04+`/`1.05` parser (`FR-2`), `ssl-cert` SAN salvage (structured & flat + CN fallback), XML entity/bomb defense, and `guess_scheme` (`FR-3`).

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
