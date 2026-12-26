"""Nmap XML ingestion, SAN salvage, and scheme guessing (FR-2, FR-3)."""

from .parser import ParseError, UnsafeXMLError, parse_nmap_xml
from .scheme import DEFAULT_PORT_SCHEME_MAP, guess_scheme

__all__ = [
    "DEFAULT_PORT_SCHEME_MAP",
    "ParseError",
    "UnsafeXMLError",
    "guess_scheme",
    "parse_nmap_xml",
]
