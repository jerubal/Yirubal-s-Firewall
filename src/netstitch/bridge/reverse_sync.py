"""Reverse-sync worker turning POST /observe callbacks into targeted Nmap runs (FR-4)."""

from __future__ import annotations

import queue
import subprocess
import threading
from typing import Any

from netstitch.config import NetStitchConfig
from netstitch.graph.repo import AssetGraph
from netstitch.nmap.parser import ParseError, parse_nmap_xml
from netstitch.nmap.runner import SubprocessRunner
from netstitch.oplog import OperatorLog
from netstitch.scope import ScopeAllowlist, validate_nmap_target, validate_port_list
from netstitch.scope.matcher import Resolver


class ReverseSyncWorker:
    """Background worker executing single targeted Nmap runs for Burp observations."""

    def __init__(
        self,
        graph: AssetGraph,
        scope: ScopeAllowlist,
        *,
        config: NetStitchConfig | None = None,
        oplog: OperatorLog | None = None,
        subprocess_runner: SubprocessRunner | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        self.graph = graph
        self.scope = scope
        self.config = config or NetStitchConfig()
        self.oplog = oplog
        self._runner: Any = subprocess_runner or subprocess.run
        self._resolver = resolver
        self._queue: queue.Queue[tuple[str, tuple[int, ...], str, str | None] | None] = queue.Queue()
        self._thread: threading.Thread | None = None
        self.completed_runs = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def enqueue(self, host: str, ports: tuple[int, ...], source: str, via_url: str | None) -> None:
        self._queue.put((host, ports, source, via_url))

    def process_one(self, host: str, ports: tuple[int, ...], source: str, via_url: str | None) -> int | None:
        """Execute one validated, scope-checked targeted Nmap probe."""
        clean_host = validate_nmap_target(host)
        clean_ports = validate_port_list(ports)
        decision = self.scope.check_target(clean_host, resolver=self._resolver)
        self.graph.record_scope_check(decision, action="reverse_sync")
        if not decision.allowed:
            self.graph.record_change(
                f"out_of_scope_seen:reverse_sync_worker:{clean_host}",
                "out_of_scope_seen",
                clean_host,
                detail={"source": source, "via_url": via_url, "reason": decision.reason},
            )
            return None

        port_str = ",".join(str(p) for p in clean_ports)
        argv = [
            self.config.nmap_bin,
            "-Pn",
            "-p",
            port_str,
            "--script",
            "http-title",
            "--script-timeout",
            self.config.nmap_script_timeout,
            "--max-rate",
            str(self.config.nmap_max_rate),
            "-oX",
            "-",
            "--",
            clean_host,
        ]
        scan_id = self.graph.create_scan(
            profile="reverse_sync",
            port_spec=port_str,
            scope=self.scope.allow_rules,
            exclude=self.scope.exclude_rules,
            argv=argv,
        )
        if self.oplog is not None:
            self.oplog.append("reverse_sync_nmap", scan_id=scan_id, host=clean_host, ports=port_str, argv=argv)

        try:
            completed = self._runner(
                argv,
                shell=False,
                capture_output=True,
                timeout=self.config.nmap_timeout_seconds,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            self.graph.finish_scan(scan_id, exit_code=124, stderr_tail=str(exc))
            return None

        stderr_tail = (
            completed.stderr.decode("utf-8", errors="replace")[-2000:]
            if isinstance(completed.stderr, bytes)
            else str(completed.stderr or "")[-2000:]
        )
        if completed.returncode != 0:
            self.graph.finish_scan(scan_id, exit_code=completed.returncode, stderr_tail=stderr_tail)
            return None

        try:
            parsed = parse_nmap_xml(completed.stdout)
        except ParseError as exc:
            self.graph.finish_scan(scan_id, exit_code=2, stderr_tail=f"{exc}\n{stderr_tail}".strip())
            return None

        self.graph.ingest_parsed_scan(
            scan_id,
            parsed,
            scheme_map=self.config.port_scheme_map,
            enqueue_handoffs=True,
        )
        self.graph.finish_scan(scan_id, exit_code=0, stderr_tail=stderr_tail or None)
        self.completed_runs += 1
        return scan_id

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            host, ports, source, via_url = item
            self.process_one(host, ports, source, via_url)
