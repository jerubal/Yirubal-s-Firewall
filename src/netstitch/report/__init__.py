"""Deterministic Markdown, optional HTML, and SARIF 2.1.0 reporting (FR-16, v0.2.0)."""

from .html import render_html_report, write_html_report
from .markdown import render_markdown_report, write_markdown_report
from .sarif import build_sarif_dict, render_sarif_report, write_sarif_report

__all__ = [
    "build_sarif_dict",
    "render_html_report",
    "render_markdown_report",
    "render_sarif_report",
    "write_html_report",
    "write_markdown_report",
    "write_sarif_report",
]
