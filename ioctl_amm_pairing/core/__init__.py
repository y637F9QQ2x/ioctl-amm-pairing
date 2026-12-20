"""Pure-Python core of the Access-Mode-Mismatch pairing analyzer (no Binary Ninja)."""

from __future__ import annotations

__all__ = ("analyze", "markdown_report", "parse_driver", "text_report")

from .crossjoin import analyze
from .model import parse_driver
from .report import markdown_report, text_report
