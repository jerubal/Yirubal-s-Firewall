"""Continuous headless watch mode with lockfile, clean shutdown, and pruning (FR-15, NFR-2)."""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from netstitch.asymmetry import detect_reason_diffs
from netstitch.config import NetStitchConfig
from netstitch.diff import diff_scans
from netstitch.graph.repo import AssetGraph
from netstitch.nmap.runner import SubprocessRunner, run_nmap_scan
from netstitch.oplog import OperatorLog
from netstitch.scope import ScopeAllowlist


class LockfileError(RuntimeError):
    """Raised when another watch instance already holds the engagement lockfile."""


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        process_query_limited = 0x1000
        still_active = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(process_query_limited, False, pid)
        if handle == 0:
            # ERROR_ACCESS_DENIED (5) means the process exists but is owned by another user.
            return kernel32.GetLastError() == 5
        try:
            exit_code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class InstanceLock:
    """Exclusive single-instance lockfile using atomic O_CREAT | O_EXCL."""

    def __init__(self, lock_path: str | Path) -> None:
        self.path = Path(lock_path)
        self._acquired = False

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for _attempt in range(2):
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
                finally:
                    os.close(fd)
                self._acquired = True
                return
            except FileExistsError:
                try:
                    existing_pid = int(self.path.read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    raise LockfileError(f"Watch lockfile already held: {self.path}")
                if _pid_is_alive(existing_pid):
                    raise LockfileError(
                        f"Watch lockfile already held by PID {existing_pid}: {self.path}"
                    )
                # Reclaim stale lock from a dead PID.
                try:
                    self.path.unlink()
                except OSError as exc:
                    raise LockfileError(f"Unable to clear stale lockfile {self.path}: {exc}") from exc
        raise LockfileError(f"Unable to acquire lockfile: {self.path}")

    def release(self) -> None:
        if self._acquired:
            try:
                self.path.unlink(missing_ok=True)
            finally:
                self._acquired = False

    def __enter__(self) -> InstanceLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def prune_retention(
    graph: AssetGraph,
    *,
    retention_days: int = 14,
    now: datetime | None = None,
) -> dict[str, int]:
    """Prune stale raw observation/audit rows while preserving live graph & change timeline."""
    if retention_days < 1:
        raise ValueError("retention_days must be >= 1")
    ref = now if now is not None else datetime.now(timezone.utc)
    cutoff = (ref - timedelta(days=retention_days)).isoformat(timespec="microseconds").replace("+00:00", "Z")

    with graph.transaction():
        # Preserve the two most recent scans so `diff` always has a comparison pair.
        recent_ids = {
            int(r["id"])
            for r in graph.conn.execute("SELECT id FROM scan ORDER BY id DESC LIMIT 2").fetchall()
        }
        old_scans = [
            int(r["id"])
            for r in graph.conn.execute(
                "SELECT id FROM scan WHERE started_at < ?",
                (cutoff,),
            ).fetchall()
            if int(r["id"]) not in recent_ids
        ]
        deleted_scans = 0
        if old_scans:
            placeholders = ",".join("?" for _ in old_scans)
            cur = graph.conn.execute(
                f"DELETE FROM scan WHERE id IN ({placeholders})",
                old_scans,
            )
            deleted_scans = cur.rowcount

        cur_sc = graph.conn.execute(
            "DELETE FROM scope_check WHERE checked_at < ?",
            (cutoff,),
        )
        deleted_scope_checks = cur_sc.rowcount

    return {"deleted_scans": deleted_scans, "deleted_scope_checks": deleted_scope_checks}


class WatchRunner:
    """Headless continuous scan -> diff -> prune orchestrator (FR-15)."""

    def __init__(
        self,
        graph: AssetGraph,
        scope: ScopeAllowlist,
        targets: Sequence[str],
        *,
        config: NetStitchConfig | None = None,
        lock_path: str | Path | None = None,
        interval_seconds: int = 3600,
        retention_days: int = 14,
        oplog: OperatorLog | None = None,
        subprocess_runner: SubprocessRunner | None = None,
        on_cycle: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.graph = graph
        self.scope = scope
        self.targets = tuple(targets)
        self.config = config or NetStitchConfig()
        self.interval_seconds = max(1, int(interval_seconds))
        self.retention_days = max(1, int(retention_days))
        self.oplog = oplog
        self._subprocess_runner = subprocess_runner
        self._on_cycle = on_cycle
        default_lock = (
            Path(f"{self.config.db_path}.watch.lock")
            if self.config.db_path != ":memory:"
            else Path("netstitch.watch.lock")
        )
        self.lock_path = Path(lock_path) if lock_path else default_lock
        self.stop_event = threading.Event()
        self._last_scan_id: int | None = self._find_latest_scan_id()

    def _find_latest_scan_id(self) -> int | None:
        with self.graph._lock:
            row = self.graph.conn.execute("SELECT MAX(id) AS max_id FROM scan").fetchone()
            return int(row["max_id"]) if row and row["max_id"] is not None else None

    def request_stop(self) -> None:
        self.stop_event.set()

    def run_cycle(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Run a single scan -> diff -> reason-diff -> prune cycle."""
        scan_id, parsed, argv = run_nmap_scan(
            self.targets,
            scope=self.scope,
            graph=self.graph,
            config=self.config,
            dry_run=dry_run,
            subprocess_runner=self._subprocess_runner,
        )
        events: list[dict[str, Any]] = []
        reason_diffs: list[dict[str, Any]] = []
        if not dry_run and self._last_scan_id is not None and self._last_scan_id != scan_id:
            events = diff_scans(self.graph, self._last_scan_id, scan_id)
            reason_diffs = detect_reason_diffs(self.graph, self._last_scan_id, scan_id)

        if not dry_run:
            self._last_scan_id = scan_id
            pruned = prune_retention(self.graph, retention_days=self.retention_days)
        else:
            pruned = {"deleted_scans": 0, "deleted_scope_checks": 0}

        summary: dict[str, Any] = {
            "event": "watch_cycle",
            "scan_id": scan_id,
            "dry_run": dry_run,
            "argv": argv,
            "hosts_parsed": len(parsed.hosts) if parsed else 0,
            "changes_emitted": len(events),
            "reason_diffs": len(reason_diffs),
            "pruned": pruned,
        }
        if self.oplog is not None:
            self.oplog.append("watch_cycle", **summary)
        if self._on_cycle is not None:
            self._on_cycle(summary)
        return summary

    def run(
        self,
        *,
        once: bool = False,
        max_cycles: int | None = None,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Acquire exclusive lockfile and execute one or more watch cycles."""
        summaries: list[dict[str, Any]] = []
        with InstanceLock(self.lock_path):
            cycles = 0
            while not self.stop_event.is_set():
                summaries.append(self.run_cycle(dry_run=dry_run))
                cycles += 1
                if once or (max_cycles is not None and cycles >= max_cycles):
                    break
                self.stop_event.wait(self.interval_seconds)
        return summaries
