"""Persistent SQLite asset graph (FR-5, FR-6, Appendix A)."""

from .repo import AssetGraph
from .schema import SCHEMA_VERSION, apply_migrations, canonical_json, enforce_private_permissions

__all__ = [
    "AssetGraph",
    "SCHEMA_VERSION",
    "apply_migrations",
    "canonical_json",
    "enforce_private_permissions",
]
