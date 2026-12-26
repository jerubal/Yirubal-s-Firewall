"""TOML configuration loader and validator (§5.1)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netstitch.nmap.scheme import DEFAULT_PORT_SCHEME_MAP

VALID_PROFILES = frozenset({"standard", "full_state"})
VALID_TIMINGS = frozenset({"T0", "T1", "T2", "T3", "T4", "T5"})


class ConfigError(ValueError):
    """Raised when TOML configuration contains invalid values."""


@dataclass(frozen=True, slots=True)
class NetStitchConfig:
    """Validated runtime configuration for NetStitch."""

    scope: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    db_path: str = "netstitch.db"
    concurrency: int = 8
    per_host_delay_ms: int = 100
    jitter_ms: int = 0
    nmap_bin: str = "nmap"
    nmap_profile: str = "standard"
    nmap_port_spec: str = "top-1000"
    nmap_max_rate: int = 100
    nmap_scan_delay_ms: int = 100
    nmap_timing: str = "T3"
    nmap_script_timeout: str = "15s"
    nmap_timeout_seconds: int = 300
    port_scheme_map: dict[int, str] = field(
        default_factory=lambda: dict(DEFAULT_PORT_SCHEME_MAP)
    )
    bridge_bind: str = "127.0.0.1"
    bridge_port: int = 8765
    lease_seconds: int = 60
    token_file: str = "netstitch.bridge.token"
    allow_remote_bind: bool = False

    def __post_init__(self) -> None:
        if self.concurrency < 1:
            raise ConfigError("concurrency must be >= 1")
        if self.per_host_delay_ms < 0:
            raise ConfigError("per_host_delay_ms must be >= 0")
        if self.jitter_ms < 0:
            raise ConfigError("jitter_ms must be >= 0")
        if self.nmap_profile not in VALID_PROFILES:
            raise ConfigError(f"nmap_profile must be one of {sorted(VALID_PROFILES)}")
        if self.nmap_timing not in VALID_TIMINGS:
            raise ConfigError(f"nmap_timing must be one of {sorted(VALID_TIMINGS)}")
        if self.nmap_max_rate < 1:
            raise ConfigError("nmap_max_rate must be >= 1")
        if self.nmap_scan_delay_ms < 0:
            raise ConfigError("nmap_scan_delay_ms must be >= 0")
        if self.nmap_timeout_seconds < 1:
            raise ConfigError("nmap_timeout_seconds must be >= 1")
        if not (1 <= self.bridge_port <= 65535):
            raise ConfigError("bridge_port must be in 1..65535")
        if self.lease_seconds < 1:
            raise ConfigError("lease_seconds must be >= 1")
        for port, scheme in self.port_scheme_map.items():
            if not (1 <= int(port) <= 65535):
                raise ConfigError(f"Invalid port in port_scheme_map: {port}")
            if scheme not in ("http", "https"):
                raise ConfigError(f"Invalid scheme in port_scheme_map[{port}]: {scheme!r}")


def _as_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ConfigError(f"{field_name} must be a list of strings")
    return tuple(x.strip() for x in raw if x.strip())


def load_config(path: str | Path) -> NetStitchConfig:
    """Load and validate a TOML configuration file."""
    cfg_path = Path(path)
    try:
        raw_text = cfg_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Unable to read config file {cfg_path}: {exc}") from exc

    try:
        data = tomllib.loads(raw_text.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Invalid TOML config {cfg_path}: {exc}") from exc

    if "wordlist" in data or "wordlist_paths" in data:
        raise ConfigError("Wordlist fuzzing paths are out of scope in v1 (SRS §1.4 / §3.7)")

    rate = data.get("rate_limits", {})
    if not isinstance(rate, dict):
        raise ConfigError("rate_limits must be a TOML table")

    nmap_cfg = data.get("nmap", {})
    if not isinstance(nmap_cfg, dict):
        raise ConfigError("nmap must be a TOML table")

    bridge_cfg = data.get("bridge", {})
    if not isinstance(bridge_cfg, dict):
        raise ConfigError("bridge must be a TOML table")

    scheme_map = dict(DEFAULT_PORT_SCHEME_MAP)
    raw_map = data.get("port_scheme_map", {})
    if not isinstance(raw_map, dict):
        raise ConfigError("port_scheme_map must be a TOML table")
    for k, v in raw_map.items():
        try:
            port_num = int(k)
        except ValueError as exc:
            raise ConfigError(f"Non-integer port key in port_scheme_map: {k!r}") from exc
        if not isinstance(v, str):
            raise ConfigError(f"Scheme for port {k} must be a string")
        scheme_map[port_num] = v.strip().lower()

    return NetStitchConfig(
        scope=_as_str_tuple(data.get("scope"), "scope"),
        exclude=_as_str_tuple(data.get("exclude"), "exclude"),
        db_path=str(data.get("db_path", "netstitch.db")),
        concurrency=int(rate.get("concurrency", 8)),
        per_host_delay_ms=int(rate.get("per_host_delay_ms", 100)),
        jitter_ms=int(rate.get("jitter_ms", 0)),
        nmap_bin=str(nmap_cfg.get("bin", "nmap")),
        nmap_profile=str(nmap_cfg.get("profile", "standard")),
        nmap_port_spec=str(nmap_cfg.get("port_spec", "top-1000")),
        nmap_max_rate=int(nmap_cfg.get("max_rate", 100)),
        nmap_scan_delay_ms=int(nmap_cfg.get("scan_delay_ms", 100)),
        nmap_timing=str(nmap_cfg.get("timing", "T3")),
        nmap_script_timeout=str(nmap_cfg.get("script_timeout", "15s")),
        nmap_timeout_seconds=int(nmap_cfg.get("timeout_seconds", 300)),
        port_scheme_map=scheme_map,
        bridge_bind=str(bridge_cfg.get("bind", "127.0.0.1")),
        bridge_port=int(bridge_cfg.get("port", 8765)),
        lease_seconds=int(bridge_cfg.get("lease_seconds", 60)),
        token_file=str(bridge_cfg.get("token_file", "netstitch.bridge.token")),
        allow_remote_bind=bool(bridge_cfg.get("allow_remote_bind", False)),
    )
