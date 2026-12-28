"""Controlled, logged Nmap subprocess wrapper (FR-1, FR-17, FR-18)."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence
from typing import Any

from netstitch.config import NetStitchConfig
from netstitch.graph.repo import AssetGraph
from netstitch.models import ParsedScan
from netstitch.scope import ScopeAllowlist, ScopeError, validate_nmap_target
from netstitch.scope.matcher import Resolver

from .parser import ParseError, parse_nmap_xml

_SCRIPT_TIMEOUT_RE = re.compile(r"^\d+[smh]?$")
_TOP_PORTS_RE = re.compile(r"^top-(\d+)$", re.IGNORECASE)
_PORT_TOKEN_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
_SAFE_SCRIPTS = "ssl-cert,http-title,http-headers,http-methods"
_SAFE_SCRIPT_ARGS = "http-methods.test-all=false"

SubprocessRunner = Callable[..., subprocess.CompletedProcess[bytes]]


class NmapExecutionError(RuntimeError):
    """Raised when Nmap execution fails, times out, or emits invalid XML."""

    def __init__(self, message: str, *, exit_code: int = 1, stderr_tail: str = "") -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stderr_tail = stderr_tail


def _port_spec_to_args(port_spec: str) -> list[str]:
    spec = port_spec.strip().lower()
    if not spec:
        raise ScopeError("port_spec must not be empty")
    if spec == "all":
        return ["-p-"]
    top_match = _TOP_PORTS_RE.match(spec)
    if top_match:
        count = int(top_match.group(1))
        if not (1 <= count <= 65535):
            raise ScopeError(f"top-ports count out of range (1..65535): {count}")
        return ["--top-ports", str(count)]

    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if not parts:
        raise ScopeError(f"Invalid port_spec: {port_spec!r}")
    normalized: list[str] = []
    for part in parts:
        match = _PORT_TOKEN_RE.match(part)
        if not match:
            raise ScopeError(f"Invalid port specification token: {part!r}")
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        if not (1 <= start <= 65535) or not (1 <= end <= 65535) or start > end:
            raise ScopeError(f"Port range out of bounds (1..65535): {part!r}")
        normalized.append(part)
    return ["-p", ",".join(normalized)]


def build_nmap_argv(
    targets: Sequence[str],
    *,
    profile: str = "standard",
    port_spec: str = "top-1000",
    max_rate: int = 100,
    scan_delay_ms: int = 100,
    timing: str = "T3",
    script_timeout: str = "15s",
    nmap_bin: str = "nmap",
    excludes: Sequence[str] = (),
) -> list[str]:
    """Construct a safe, controlled Nmap argv with `--` before targets."""
    if profile not in ("standard", "full_state"):
        raise ScopeError(f"Unsupported scan profile: {profile!r}")
    if timing not in ("T0", "T1", "T2", "T3", "T4", "T5"):
        raise ScopeError(f"Unsupported timing template: {timing!r}")
    if max_rate < 1 or scan_delay_ms < 0:
        raise ScopeError("Invalid Nmap rate parameters")
    if not _SCRIPT_TIMEOUT_RE.match(script_timeout.strip()):
        raise ScopeError(f"Invalid script_timeout: {script_timeout!r}")
    if not targets:
        raise ScopeError("At least one target is required")

    validated_targets = [validate_nmap_target(t) for t in targets]
    validated_excludes = [validate_nmap_target(e) for e in excludes]

    argv = [
        nmap_bin,
        "-Pn",
        "-sV",
    ]
    if profile == "standard":
        argv.append("--open")
    argv.extend(_port_spec_to_args(port_spec))
    if validated_excludes:
        argv.extend(["--exclude", ",".join(validated_excludes)])
    argv.extend(
        [
            f"-{timing}",
            "--max-rate",
            str(max_rate),
            "--scan-delay",
            f"{scan_delay_ms}ms",
            "--script",
            _SAFE_SCRIPTS,
            "--script-args",
            _SAFE_SCRIPT_ARGS,
            "--script-timeout",
            script_timeout.strip(),
            "-oX",
            "-",
            "--",
            *validated_targets,
        ]
    )
    return argv


def _tail_stderr(stderr: bytes | str | None, max_chars: int = 2000) -> str:
    if stderr is None:
        return ""
    text = stderr.decode("utf-8", errors="replace") if isinstance(stderr, bytes) else stderr
    return text[-max_chars:] if len(text) > max_chars else text


def run_nmap_scan(
    targets: Sequence[str],
    *,
    scope: ScopeAllowlist,
    graph: AssetGraph,
    config: NetStitchConfig | None = None,
    profile: str | None = None,
    port_spec: str | None = None,
    dry_run: bool = False,
    enqueue_handoffs: bool = True,
    subprocess_runner: SubprocessRunner | None = None,
    resolver: Resolver | None = None,
) -> tuple[int, ParsedScan | None, list[str]]:
    """Validate targets against C1, invoke Nmap safely, and ingest into AssetGraph."""
    cfg = config or NetStitchConfig()
    active_profile = profile or cfg.nmap_profile
    active_ports = port_spec or cfg.nmap_port_spec
    scope.require_non_empty()

    allowed_targets: list[str] = []
    nmap_excludes: list[str] = []
    seen_excludes: set[str] = set()
    for raw_target in targets:
        if "/" in raw_target:
            decision, overlapping = scope.check_cidr(raw_target)
            graph.record_scope_check(decision, action="nmap")
            if decision.allowed:
                allowed_targets.append(validate_nmap_target(raw_target))
                for ex in overlapping:
                    if ex not in seen_excludes:
                        seen_excludes.add(ex)
                        nmap_excludes.append(ex)
            else:
                graph.record_change(
                    f"out_of_scope_seen:nmap:{raw_target}",
                    "out_of_scope_seen",
                    raw_target,
                    detail={"action": "nmap", "reason": decision.reason},
                )
            continue

        decision = scope.check_target(raw_target, resolver=resolver)
        graph.record_scope_check(decision, action="nmap")
        if decision.allowed:
            validated = validate_nmap_target(raw_target)
            # If allowed only by IP/CIDR rule (not explicit domain rule), pass resolved IP
            # to Nmap to avoid DNS-rebinding TOCTOU between Python check and Nmap launch.
            if (
                decision.resolved_ip
                and not scope.is_host_explicitly_allowed(validated)
            ):
                allowed_targets.append(decision.resolved_ip)
            else:
                allowed_targets.append(validated)
        else:
            graph.record_change(
                f"out_of_scope_seen:nmap:{raw_target}",
                "out_of_scope_seen",
                raw_target,
                detail={"action": "nmap", "reason": decision.reason},
            )

    if not allowed_targets:
        raise ScopeError("All targets denied by scope allowlist; refusing to run Nmap (C1).")

    argv = build_nmap_argv(
        allowed_targets,
        profile=active_profile,
        port_spec=active_ports,
        max_rate=cfg.nmap_max_rate,
        scan_delay_ms=cfg.nmap_scan_delay_ms,
        timing=cfg.nmap_timing,
        script_timeout=cfg.nmap_script_timeout,
        nmap_bin=cfg.nmap_bin,
        excludes=nmap_excludes,
    )

    scan_id = graph.create_scan(
        profile=active_profile,
        port_spec=active_ports,
        scope=scope.allow_rules,
        exclude=scope.exclude_rules,
        argv=argv,
    )

    if dry_run:
        graph.finish_scan(scan_id, exit_code=0, stderr_tail="dry-run")
        return scan_id, None, argv

    runner: Any = subprocess_runner or subprocess.run
    try:
        completed = runner(
            argv,
            shell=False,
            capture_output=True,
            timeout=cfg.nmap_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        tail = _tail_stderr(exc.stderr)
        graph.finish_scan(scan_id, exit_code=124, stderr_tail=tail or "timeout")
        raise NmapExecutionError(
            f"Nmap timed out after {cfg.nmap_timeout_seconds}s",
            exit_code=124,
            stderr_tail=tail,
        ) from exc
    except OSError as exc:
        graph.finish_scan(scan_id, exit_code=127, stderr_tail=str(exc))
        raise NmapExecutionError(
            f"Failed to execute Nmap binary {cfg.nmap_bin!r}: {exc}",
            exit_code=127,
            stderr_tail=str(exc),
        ) from exc

    stderr_tail = _tail_stderr(completed.stderr)
    if completed.returncode != 0:
        graph.finish_scan(scan_id, exit_code=completed.returncode, stderr_tail=stderr_tail)
        raise NmapExecutionError(
            f"Nmap exited with code {completed.returncode}: {stderr_tail}",
            exit_code=completed.returncode,
            stderr_tail=stderr_tail,
        )

    try:
        parsed = parse_nmap_xml(completed.stdout)
    except ParseError as exc:
        graph.finish_scan(scan_id, exit_code=2, stderr_tail=f"{exc}\n{stderr_tail}".strip())
        raise NmapExecutionError(
            f"Nmap produced invalid XML: {exc}",
            exit_code=2,
            stderr_tail=stderr_tail,
        ) from exc

    graph.ingest_parsed_scan(
        scan_id,
        parsed,
        scheme_map=cfg.port_scheme_map,
        enqueue_handoffs=enqueue_handoffs,
    )
    graph.finish_scan(scan_id, exit_code=0, stderr_tail=stderr_tail or None)
    return scan_id, parsed, argv
