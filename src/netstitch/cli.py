"""NetStitch CLI entrypoint (Phase 1 MVP + Phase 2 Differentiators)."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from collections.abc import Sequence

from netstitch import __version__
from netstitch.asymmetry import (
    detect_asymmetry_for_probe,
    detect_reason_diffs,
    select_filtered_candidates,
)
from netstitch.bridge import BridgeServer, ReverseSyncWorker
from netstitch.config import ConfigError, NetStitchConfig, load_config
from netstitch.diff import diff_scans, query_changes
from netstitch.discovery import ingest_masscan_file
from netstitch.graph import AssetGraph
from netstitch.nmap.parser import ParseError
from netstitch.nmap.runner import NmapExecutionError, run_nmap_scan
from netstitch.oplog import OperatorLog
from netstitch.probe import (
    WEB_SCHEMES,
    TrafficGovernor,
    fingerprint_port,
    replay_vhosts_for_port,
)
from netstitch.provenance import get_endpoint_provenance, list_provenance
from netstitch.report import (
    render_html_report,
    render_markdown_report,
    render_sarif_report,
    write_html_report,
    write_markdown_report,
    write_sarif_report,
)
from netstitch.scope import ScopeAllowlist, ScopeError
from netstitch.watch import LockfileError, WatchRunner


def _emit(payload: dict[str, object], *, as_json: bool, text: str) -> None:
    if as_json:
        print(json.dumps(payload, separators=(",", ":"), sort_keys=True), flush=True)
    else:
        print(text, flush=True)


def _merge_config(args: argparse.Namespace) -> NetStitchConfig:
    base = load_config(args.config) if args.config else NetStitchConfig()
    scope = tuple(args.scope) if args.scope else base.scope
    exclude = tuple(args.exclude) if args.exclude else base.exclude
    return NetStitchConfig(
        scope=scope,
        exclude=exclude,
        db_path=args.db or base.db_path,
        concurrency=getattr(args, "concurrency", None) or base.concurrency,
        per_host_delay_ms=(
            args.rate if getattr(args, "rate", None) is not None else base.per_host_delay_ms
        ),
        jitter_ms=base.jitter_ms,
        nmap_bin=base.nmap_bin,
        nmap_profile=getattr(args, "profile", None) or base.nmap_profile,
        nmap_port_spec=getattr(args, "ports", None) or base.nmap_port_spec,
        nmap_max_rate=getattr(args, "max_rate", None) or base.nmap_max_rate,
        nmap_scan_delay_ms=base.nmap_scan_delay_ms,
        nmap_timing=base.nmap_timing,
        nmap_script_timeout=base.nmap_script_timeout,
        nmap_timeout_seconds=base.nmap_timeout_seconds,
        port_scheme_map=base.port_scheme_map,
        bridge_bind=getattr(args, "bind", None) or base.bridge_bind,
        bridge_port=getattr(args, "port", None) or base.bridge_port,
        lease_seconds=getattr(args, "lease_seconds", None) or base.lease_seconds,
        token_file=getattr(args, "token_file", None) or base.token_file,
        allow_remote_bind=bool(
            getattr(args, "allow_remote_bind", False) or base.allow_remote_bind
        ),
    )


def _open_oplog(path: str | None) -> OperatorLog | None:
    return OperatorLog(path) if path else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netstitch",
        description="Unified Network-Web Attack Surface Stitching Tool",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="Path to TOML configuration file")
    common.add_argument("--db", help="Path to SQLite asset graph DB")
    common.add_argument("--scope", action="append", default=[], help="Allowlist IP/CIDR/domain (repeatable)")
    common.add_argument("--exclude", action="append", default=[], help="Exclusion IP/CIDR/domain (repeatable)")
    common.add_argument("--concurrency", type=int, help="Global probe concurrency cap (C2)")
    common.add_argument("--rate", type=int, help="Per-IP inter-request delay in ms (C2)")
    common.add_argument("--oplog", help="Append-only redacted UTC JSONL operator log path (FR-19)")
    common.add_argument("--json", action="store_true", help="Emit machine-readable JSON/NDJSON")

    scan_p = sub.add_parser("scan", parents=[common], help="Run scoped Nmap discovery into the asset graph")
    scan_p.add_argument("targets", nargs="*", help="Target IPs, CIDRs, or hostnames")
    scan_p.add_argument("--profile", choices=["standard", "full_state"], help="Nmap scan profile")
    scan_p.add_argument("--ports", help="Port spec (e.g. top-1000, all, 80,443,8000-8100)")
    scan_p.add_argument("--max-rate", type=int, help="Nmap --max-rate cap (C2)")
    scan_p.add_argument("--dry-run", action="store_true", help="Print planned argv without sending packets")
    scan_p.add_argument("--retry-failed", action="store_true", help="Re-queue previously failed handoffs before scanning")

    probe_p = sub.add_parser("probe", parents=[common], help="Run active fingerprinting, asymmetry & vhost replay")
    probe_p.add_argument("--probe-ws", action="store_true", help="Attempt WebSocket Upgrade checks (FR-10)")
    probe_p.add_argument("--probe-filtered", help="Explicit comma-separated filtered ports to probe (FR-11)")
    probe_p.add_argument("--allow-host-header-on-scoped-ip", action="store_true", help="Replay SAN Host headers to in-scope IPs (FR-12)")
    probe_p.add_argument("--vhost-cap", type=int, default=50, help="Max candidate vhosts per port")
    probe_p.add_argument("--reprobe", action="store_true", help="Re-probe ports that already have a verified scheme (C4)")
    probe_p.add_argument("--dry-run", action="store_true", help="List planned probe targets without sending packets")

    serve_p = sub.add_parser("serve", parents=[common], help="Run authenticated localhost bridge server")
    serve_p.add_argument("--bind", help="Bind address (default 127.0.0.1)")
    serve_p.add_argument("--port", type=int, help="Bridge port (default 8765)")
    serve_p.add_argument("--lease-seconds", type=int, help="Handoff lease timeout in seconds")
    serve_p.add_argument("--token-file", help="Path to write mode-0600 bearer token file")
    serve_p.add_argument("--allow-remote-bind", action="store_true", help="Explicitly permit non-loopback bind")

    diff_p = sub.add_parser("diff", parents=[common], help="Compare scans or query change events (FR-14)")
    diff_p.add_argument("--before", type=int, help="Earlier scan ID")
    diff_p.add_argument("--after", type=int, help="Later scan ID")
    diff_p.add_argument("--since", help="Time window (e.g. 1h, 30m, 2d) or UTC ISO timestamp")

    watch_p = sub.add_parser("watch", parents=[common], help="Run headless continuous scan/diff/prune loop (FR-15)")
    watch_p.add_argument("targets", nargs="*", help="Target IPs, CIDRs, or hostnames")
    watch_p.add_argument("--profile", choices=["standard", "full_state"], help="Nmap scan profile")
    watch_p.add_argument("--ports", help="Port spec (e.g. top-1000, all, 80,443)")
    watch_p.add_argument("--max-rate", type=int, help="Nmap --max-rate cap (C2)")
    watch_p.add_argument("--interval", type=int, default=3600, help="Interval between cycles in seconds")
    watch_p.add_argument("--once", action="store_true", help="Run a single watch cycle (cron friendly)")
    watch_p.add_argument("--retention-days", type=int, default=14, help="Prune raw scan observations older than N days")
    watch_p.add_argument("--lock-file", help="Path to exclusive single-instance lockfile")
    watch_p.add_argument("--dry-run", action="store_true", help="Plan watch cycle without sending packets")

    prov_p = sub.add_parser("provenance", parents=[common], help="Inspect endpoint provenance chains (FR-13)")
    prov_p.add_argument("--endpoint-id", type=int, help="Inspect a single endpoint ID")

    import_p = sub.add_parser("import-masscan", parents=[common], help="Ingest Masscan JSON/JSONL fast-sweep results (NFR-8)")
    import_p.add_argument("file", help="Path to Masscan -oJ JSON or JSONL file")
    import_p.add_argument("--no-handoffs", action="store_true", help="Do not enqueue Burp handoff rows on import")

    report_p = sub.add_parser("report", parents=[common], help="Render deterministic Markdown, HTML, or SARIF 2.1.0 report")
    report_p.add_argument("--format", choices=["markdown", "html", "sarif"], default="markdown", help="Report format")
    report_p.add_argument("--out", help="Write report to file (mode 0600) instead of stdout")

    return parser


def _parse_optional_ports(raw: str | None) -> list[int] | None:
    if not raw:
        return None
    ports: list[int] = []
    for tok in raw.split(","):
        t = tok.strip()
        if not t:
            continue
        p = int(t)
        if not (1 <= p <= 65535):
            raise ValueError(f"Port out of range: {p}")
        ports.append(p)
    return ports


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = _merge_config(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    oplog = _open_oplog(args.oplog)

    if args.command == "scan":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if not args.targets:
            print("error: at least one target is required for scan", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            if args.retry_failed:
                graph.retry_failed_handoffs()
            try:
                scan_id, parsed, nmap_argv = run_nmap_scan(
                    args.targets,
                    scope=scope,
                    graph=graph,
                    config=cfg,
                    dry_run=args.dry_run,
                )
            except (ScopeError, NmapExecutionError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1

            if oplog is not None:
                oplog.append(
                    "cli_scan",
                    scan_id=scan_id,
                    dry_run=bool(args.dry_run),
                    argv=nmap_argv,
                )

            counts = graph.row_counts()
            payload = {
                "command": "scan",
                "scan_id": scan_id,
                "dry_run": bool(args.dry_run),
                "argv": nmap_argv,
                "hosts_parsed": len(parsed.hosts) if parsed else 0,
                "row_counts": counts,
            }
            text = (
                f"dry-run scan_id={scan_id}: {' '.join(nmap_argv)}"
                if args.dry_run
                else f"scan_id={scan_id} complete: hosts={counts['host']} ports={counts['port']} handoffs={counts['handoff']}"
            )
            _emit(payload, as_json=args.json, text=text)
            return 0

    if args.command == "probe":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
            explicit_filtered = _parse_optional_ports(args.probe_filtered)
        except (ScopeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            with graph._lock:
                open_rows = graph.conn.execute(
                    """
                    SELECT p.id AS port_id, p.host_id, h.addr, p.proto, p.portid,
                           p.state, p.reason, p.guess_scheme, p.verified
                    FROM port p JOIN host h ON h.id = p.host_id
                    WHERE p.state = 'open' AND p.guess_scheme IS NOT NULL
                    ORDER BY h.addr ASC, p.portid ASC
                    """
                ).fetchall()
            open_candidates = [
                dict(r) for r in open_rows if args.reprobe or r["verified"] is None
            ]
            filtered_candidates = select_filtered_candidates(
                graph,
                explicit_ports=explicit_filtered,
                scheme_map=cfg.port_scheme_map,
            )
            candidates = [*open_candidates, *filtered_candidates]

            if args.dry_run:
                planned = [f"{c['addr']}:{c['portid']} ({c['state']})" for c in candidates]
                _emit(
                    {"command": "probe", "dry_run": True, "planned": planned},
                    as_json=args.json,
                    text="dry-run probe targets: " + (", ".join(planned) if planned else "none"),
                )
                return 0

            governor = TrafficGovernor(
                max_concurrency=cfg.concurrency,
                per_host_delay_ms=cfg.per_host_delay_ms,
                jitter_ms=cfg.jitter_ms,
            )
            probed = 0
            asym_count = 0
            vhosts_discovered: list[str] = []

            for c in candidates:
                res = fingerprint_port(
                    c["addr"],
                    int(c["portid"]),
                    scope=scope,
                    graph=graph,
                    governor=governor,
                    guess_hint=c["guess_scheme"],
                    probe_ws=args.probe_ws,
                )
                graph.update_port_verified(int(c["port_id"]), res.verified)
                probed += 1

                asym = detect_asymmetry_for_probe(
                    graph,
                    int(c["host_id"]),
                    int(c["port_id"]),
                    addr=str(c["addr"]),
                    portid=int(c["portid"]),
                    nmap_state=str(c["state"]),
                    nmap_reason=c["reason"],
                    probe_result=res,
                )
                if asym is not None:
                    asym_count += 1

                if res.verified in WEB_SCHEMES:
                    url_host = f"[{c['addr']}]" if ":" in str(c["addr"]) else str(c["addr"])
                    scheme = "https" if res.verified in ("https", "h2", "wss") else "http"
                    graph.enqueue_handoff(int(c["port_id"]), f"{scheme}://{url_host}:{c['portid']}/", vhost="")
                    if c["state"] == "open":
                        vh_res = replay_vhosts_for_port(
                            graph,
                            int(c["port_id"]),
                            scope=scope,
                            governor=governor,
                            candidate_cap=args.vhost_cap,
                            allow_host_header_on_scoped_ip=args.allow_host_header_on_scoped_ip,
                        )
                        vhosts_discovered.extend(vh_res.discovered_vhosts)

            if oplog is not None:
                oplog.append(
                    "cli_probe",
                    probed=probed,
                    asymmetric_findings=asym_count,
                    vhosts_discovered=vhosts_discovered,
                )

            _emit(
                {
                    "command": "probe",
                    "dry_run": False,
                    "probed": probed,
                    "asymmetric_findings": asym_count,
                    "vhosts_discovered": vhosts_discovered,
                },
                as_json=args.json,
                text=(
                    f"probe complete: probed={probed} "
                    f"asymmetric={asym_count} vhosts={len(vhosts_discovered)}"
                ),
            )
            return 0

    if args.command == "serve":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            worker = ReverseSyncWorker(graph, scope, config=cfg, oplog=oplog)
            try:
                bridge = BridgeServer(
                    graph,
                    scope,
                    bind=cfg.bridge_bind,
                    port=cfg.bridge_port,
                    lease_seconds=cfg.lease_seconds,
                    token_file=cfg.token_file,
                    allow_remote_bind=cfg.allow_remote_bind,
                    on_observe=worker.enqueue,
                )
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            if oplog is not None:
                oplog.add_secret(bridge.token)
                oplog.append("bridge_started", url=bridge.url, token=bridge.token)

            worker.start()

            def _handle_stop(_signum: int, _frame: object) -> None:
                threading.Thread(target=bridge.stop, daemon=True).start()

            signal.signal(signal.SIGINT, _handle_stop)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, _handle_stop)

            _emit(
                {
                    "event": "bridge_started",
                    "url": bridge.url,
                    "token_file": str(bridge.token_file_path) if bridge.token_file_path else None,
                    "lease_seconds": bridge.lease_seconds,
                },
                as_json=args.json,
                text=(
                    f"NetStitch bridge listening on {bridge.url} "
                    f"(token file: {bridge.token_file_path})"
                ),
            )
            try:
                bridge.serve_forever()
            except KeyboardInterrupt:
                bridge.stop()
            finally:
                bridge.stop()
                worker.stop()
            return 0

    if args.command == "diff":
        with AssetGraph(cfg.db_path) as graph:
            events: list[dict[str, object]]
            if args.before is not None and args.after is not None:
                try:
                    events = diff_scans(graph, args.before, args.after)
                    reason_diffs = detect_reason_diffs(graph, args.before, args.after)
                except ValueError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 2
                if oplog is not None:
                    oplog.append("cli_diff", before=args.before, after=args.after, count=len(events))
                payload: dict[str, object] = {
                    "command": "diff",
                    "before": args.before,
                    "after": args.after,
                    "events": events,
                    "reason_diffs": reason_diffs,
                }
            else:
                events = query_changes(graph, since=args.since)
                payload = {"command": "diff", "since": args.since, "events": events}

            text_lines = [f"{e['kind']}: {e['subject']}" for e in events]
            _emit(payload, as_json=args.json, text="\n".join(text_lines) if text_lines else "No changes.")
            return 0

    if args.command == "watch":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if not args.targets:
            print("error: at least one target is required for watch", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            watcher = WatchRunner(
                graph,
                scope,
                args.targets,
                config=cfg,
                lock_path=args.lock_file,
                interval_seconds=args.interval,
                retention_days=args.retention_days,
                oplog=oplog,
                on_cycle=(
                    (lambda s: _emit(s, as_json=True, text=""))
                    if args.json
                    else (
                        lambda s: print(
                            f"watch cycle scan_id={s['scan_id']} changes={s['changes_emitted']} pruned={s['pruned']}",
                            flush=True,
                        )
                    )
                ),
            )

            def _stop_watch(_signum: int, _frame: object) -> None:
                watcher.request_stop()

            signal.signal(signal.SIGINT, _stop_watch)
            if hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, _stop_watch)

            try:
                watcher.run(once=args.once, dry_run=args.dry_run)
            except (LockfileError, ScopeError, NmapExecutionError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            return 0

    if args.command == "provenance":
        with AssetGraph(cfg.db_path) as graph:
            if args.endpoint_id is not None:
                entry = get_endpoint_provenance(graph, args.endpoint_id)
                if entry is None:
                    print(f"error: endpoint {args.endpoint_id} not found", file=sys.stderr)
                    return 1
                _emit({"command": "provenance", "chain": entry}, as_json=args.json, text=str(entry["chain_str"]))
                return 0
            items = list_provenance(graph)
            text = "\n".join(str(i["chain_str"]) for i in items) if items else "No endpoints recorded."
            _emit({"command": "provenance", "items": items}, as_json=args.json, text=text)
            return 0

    if args.command == "import-masscan":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            try:
                scan_id, counts = ingest_masscan_file(
                    args.file,
                    scope=scope,
                    graph=graph,
                    scheme_map=cfg.port_scheme_map,
                    enqueue_handoffs=not args.no_handoffs,
                )
            except (ParseError, ScopeError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            if oplog is not None:
                oplog.append("cli_import_masscan", scan_id=scan_id, file=args.file, counts=counts)
            _emit(
                {"command": "import-masscan", "scan_id": scan_id, "counts": counts},
                as_json=args.json,
                text=(
                    f"masscan import scan_id={scan_id}: hosts={counts['hosts']} "
                    f"ports={counts['ports']} handoffs={counts['handoffs_enqueued']} "
                    f"skipped_out_of_scope={counts['skipped_out_of_scope']}"
                ),
            )
            return 0

    if args.command == "report":
        with AssetGraph(cfg.db_path) as graph:
            fmt = args.format
            if args.out:
                if fmt == "html":
                    out_path = write_html_report(graph, args.out)
                elif fmt == "sarif":
                    out_path = write_sarif_report(graph, args.out)
                else:
                    out_path = write_markdown_report(graph, args.out)
                if oplog is not None:
                    oplog.append("cli_report", output=str(out_path), format=fmt)
                _emit(
                    {"command": "report", "format": fmt, "output": str(out_path)},
                    as_json=args.json,
                    text=f"Report written to {out_path}",
                )
            else:
                if fmt == "html":
                    rendered = render_html_report(graph)
                elif fmt == "sarif":
                    rendered = render_sarif_report(graph)
                else:
                    rendered = render_markdown_report(graph)
                if args.json:
                    _emit({"command": "report", "format": fmt, "content": rendered}, as_json=True, text="")
                else:
                    print(rendered, end="")
            return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
