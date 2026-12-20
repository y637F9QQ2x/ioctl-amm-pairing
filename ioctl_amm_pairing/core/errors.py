"""Exceptions the core raises on purpose.

The core never lets a ``KeyError``, ``IndexError``, ``TypeError`` from untrusted
data, ``RecursionError`` or ``MemoryError`` escape: malformed input raises
:class:`ParseError`, and a result that would exceed a documented cap is bounded
(and reported as "at least N"), never raised.
"""

from __future__ import annotations

from typing import Optional

__all__ = ("AmmError", "LimitError", "ParseError")


class AmmError(Exception):
    """Base class of every error this analyzer raises on purpose."""


class ParseError(AmmError, ValueError):
    """The supplied driver analysis data is malformed.

    ``where`` names the part of the document at fault when it is known;
    ``reason`` is the message without that prefix.
    """

    def __init__(self, message: str, where: Optional[str] = None) -> None:
        super().__init__(message if where is None else f"{where}: {message}")
        self.reason = message
        self.where = where


class LimitError(AmmError):
    """A hard structural cap was exceeded in a way that cannot be bounded safely.

    Ordinary caps are handled by bounding the work and reporting "at least N";
    this is raised only for the few inputs that cannot be parsed at all within
    the caps (for example a document larger than the whole-document cap).
    """
