"""Classify create / IOCTL dispatch handlers into Receivers.

A handler is a function that reads ``Irp->RequestorMode`` or
``ExGetPreviousMode()`` and branches on it (a :class:`~.model.PrevModeRef`).
It is a *vulnerable* Receiver when it does not also co-test
``SL_FORCE_ACCESS_CHECK`` (``0x01``) in the create IRP stack flags: such a
handler trusts the requestor mode alone to decide whether to skip an access
check, so an Initiator that forces the mode-based check can drive it with a
mismatched mode.

A handler that does co-test ``SL_FORCE_ACCESS_CHECK`` is a guarded Receiver and
is kept for the report but excluded from the cross-product.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Set, Tuple

from .model import SL_FORCE_ACCESS_CHECK, DriverData

__all__ = ("Receiver", "find_receivers")


@dataclass(frozen=True)
class Receiver:
    """A dispatch handler that branches on the requestor's previous mode."""

    func: str
    prev_mode_addrs: Tuple[int, ...]
    tested_bits: Tuple[int, ...]
    guarded: bool

    @property
    def missing_guard(self) -> str:
        """The named guard a vulnerable Receiver omits (empty when guarded)."""
        return "" if self.guarded else "SL_FORCE_ACCESS_CHECK"


def _guards_by_func(driver: DriverData) -> Dict[str, Set[int]]:
    bits: Dict[str, Set[int]] = {}
    for guard in driver.guards:
        bits.setdefault(guard.func, set()).add(guard.bit_tested)
    return bits


def find_receivers(driver: DriverData) -> Tuple[Receiver, ...]:
    """Every function that branches on the previous mode, each marked guarded or not.

    Functions are returned once, in the order their first previous-mode read
    appears.  A function is guarded when any of its guards tests the
    ``SL_FORCE_ACCESS_CHECK`` bit.
    """
    guards = _guards_by_func(driver)
    addrs: Dict[str, list] = {}
    order = []
    for ref in driver.prev_mode_refs:
        if ref.func not in addrs:
            addrs[ref.func] = []
            order.append(ref.func)
        if ref.addr is not None and ref.addr not in addrs[ref.func]:
            addrs[ref.func].append(ref.addr)
    out = []
    for func in order:
        tested = sorted(guards.get(func, set()))
        guarded = any(bit & SL_FORCE_ACCESS_CHECK for bit in tested)
        out.append(Receiver(func, tuple(addrs[func]), tuple(tested), guarded))
    return tuple(out)
