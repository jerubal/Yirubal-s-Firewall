"""Normalized alternative discovery adapters (NFR-8)."""

from .masscan import ingest_masscan_file, parse_masscan_json

__all__ = ["ingest_masscan_file", "parse_masscan_json"]
