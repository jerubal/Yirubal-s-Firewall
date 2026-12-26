"""Fail-closed scope allowlist and input validation (C1 / FR-17)."""

from .matcher import (
    ScopeAllowlist,
    ScopeError,
    validate_nmap_target,
    validate_port_list,
)

__all__ = [
    "ScopeAllowlist",
    "ScopeError",
    "validate_nmap_target",
    "validate_port_list",
]
