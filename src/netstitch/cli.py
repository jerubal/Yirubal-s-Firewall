"""NetStitch CLI entrypoint (Phase 1 MVP: scan, serve, report)."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from collections.abc import Sequence

from netstitch.bridge import BridgeServer
from netstitch.config import ConfigError, NetStitchConfig, load_config
from netstitch.graph import AssetGraph
from netstitch.nmap.runner import NmapExecutionError, run_nmap_scan
from netstitch.report import render_markdown_report, write_markdown_report
from netstitch.scope import ScopeAllowlist, ScopeError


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
        concurrency=base.concurrency,
        per_host_delay_ms=base.per_host_delay_ms,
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netstitch",
        description="Unified Network-Web Attack Surface Stitching Tool",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="Path to TOML configuration file")
    common.add_argument("--db", help="Path to SQLite asset graph DB")
    common.add_argument("--scope", action="append", default=[], help="Allowlist IP/CIDR/domain (repeatable)")
    common.add_argument("--exclude", action="append", default=[], help="Exclusion IP/CIDR/domain (repeatable)")
    common.add_argument("--json", action="store_true", help="Emit machine-readable JSON/NDJSON")

    scan_p = sub.add_parser("scan", parents=[common], help="Run scoped Nmap discovery into the asset graph")
    scan_p.add_argument("targets", nargs="*", help="Target IPs, CIDRs, or hostnames")
    scan_p.add_argument("--profile", choices=["standard", "full_state"], help="Nmap scan profile")
    scan_p.add_argument("--ports", help="Port spec (e.g. top-1000, all, 80,443,8000-8100)")
    scan_p.add_argument("--max-rate", type=int, help="Nmap --max-rate cap (C2)")
    scan_p.add_argument("--dry-run", action="store_true", help="Print planned argv without sending packets")
    scan_p.add_argument("--retry-failed", action="store_true", help="Re-queue previously failed handoffs before scanning")

    serve_p = sub.add_parser("serve", parents=[common], help="Run authenticated localhost bridge server")
    serve_p.add_argument("--bind", help="Bind address (default 127.0.0.1)")
    serve_p.add_argument("--port", type=int, help="Bridge port (default 8765)")
    serve_p.add_argument("--lease-seconds", type=int, help="Handoff lease timeout in seconds")
    serve_p.add_argument("--token-file", help="Path to write mode-0600 bearer token file")
    serve_p.add_argument("--allow-remote-bind", action="store_true", help="Explicitly permit non-loopback bind")

    report_p = sub.add_parser("report", parents=[common], help="Render deterministic Markdown report")
    report_p.add_argument("--out", help="Write report to file (mode 0600) instead of stdout")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = _merge_config(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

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

            counts = graph.row_counts()
            payload = {
                "command": "scan",
                "scan_id": scan_id,
                "dry_run": bool(args.dry_run),
                "argv": nmap_argv,
                "hosts_parsed": len(parsed.hosts) if parsed else 0,
                "row_counts": counts,
            }
            if args.dry_run:
                text = f"dry-run scan_id={scan_id}: {' '.join(nmap_argv)}"
            else:
                text = (
                    f"scan_id={scan_id} complete: hosts={counts['host']} "
                    f"ports={counts['port']} handoffs={counts['handoff']}"
                )
            _emit(payload, as_json=args.json, text=text)
            return 0

    if args.command == "serve":
        try:
            scope = ScopeAllowlist(cfg.scope, cfg.exclude)
            scope.require_non_empty()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        with AssetGraph(cfg.db_path) as graph:
            try:
                bridge = BridgeServer(
                    graph,
                    scope,
                    bind=cfg.bridge_bind,
                    port=cfg.bridge_port,
                    lease_seconds=cfg.lease_seconds,
                    token_file=cfg.token_file,
                    allow_remote_bind=cfg.allow_remote_bind,
                )
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            def _handle_stop(_signum: int, _frame: object) -> None:
                # Invoke shutdown on a helper thread to avoid deadlocking serve_forever().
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
            return 0

    if args.command == "report":
        with AssetGraph(cfg.db_path) as graph:
            if args.out:
                out_path = write_markdown_report(graph, args.out)
                _emit(
                    {"command": "report", "output": str(out_path)},
                    as_json=args.json,
                    text=f"Report written to {out_path}",
                )
            else:
                md = render_markdown_report(graph)
                if args.json:
                    _emit({"command": "report", "markdown": md}, as_json=True, text="")
                else:
                    print(md, end="")
            return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
