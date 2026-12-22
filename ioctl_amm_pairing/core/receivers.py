"""Classify create / IOCTL dispatch handlers into Receivers.

A handler is a function that reads ``Irp->RequestorMode`` or
``ExGetPreviousMode()`` and branches on it (a :class:`~.model.PrevModeRef`).
It is a *vulnerable* Receiver when it does not also co-test
``SL_FORCE_ACCESS_CHECK`` (``0x01``) in the create IRP stack flags: such a
handler trusts the requestor mode alone to decide whether to skip an access
check, so an Initiator that forces the mode-based check can drive it with a
mismatched mode.

A handler that does co-test ``SL_FORCE_ACCESS_CHECK`` is a guarded Receiver and
is kept for the report but excluded from the cross-product.  Only a test of the
``Flags`` byte counts (``0x01`` in ``Control`` is ``SL_PENDING_RETURNED``), and
only a narrow mask that includes the bit: ``0x01``, or a mask within the 8-bit
``Flags`` byte that is not an all-ones width mask (``0x03``, ``0x07`` ... ``0xff``)
such as the zero-extension and normalization masks HLIL is full of.  A wider
mask (``0xffffffff``, ``0x7fffffff``) never counts.  A ``TEST_BIT`` guard's
constant is a bit position, so bit ``0`` is the ``SL_FORCE_ACCESS_CHECK`` test.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Set, Tuple

from .model import SL_FORCE_ACCESS_CHECK, DriverData, Guard

__all__ = ("Receiver", "find_receivers", "is_force_access_guard")

_FLAGS_BYTE = 0xFF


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


def is_force_access_guard(guard: Guard) -> bool:
    """Whether ``guard`` is a co-test of ``SL_FORCE_ACCESS_CHECK`` in ``IO_STACK_LOCATION.Flags``."""
    if guard.stack_field != "Flags":
        return False
    mask = guard.mask
    if not mask & SL_FORCE_ACCESS_CHECK or mask > _FLAGS_BYTE:
        return False
    # An all-ones width mask (0x03, 0x07 ... 0xff) is a truncation, not a flag test.
    return mask == SL_FORCE_ACCESS_CHECK or (mask & (mask + 1)) != 0


def _guards_by_func(driver: DriverData) -> Dict[str, Tuple[Set[int], bool]]:
    found: Dict[str, Tuple[Set[int], bool]] = {}
    for guard in driver.guards:
        bits, forced = found.get(guard.func, (set(), False))
        if guard.stack_field == "Flags" and guard.mask:
            bits.add(guard.mask)
        found[guard.func] = (bits, forced or is_force_access_guard(guard))
    return found


def find_receivers(driver: DriverData) -> Tuple[Receiver, ...]:
    """Every function that branches on the previous mode, each marked guarded or not.

    Functions are returned once, in the order their first previous-mode read
    appears.  A function is guarded when any of its guards is a co-test of
    ``SL_FORCE_ACCESS_CHECK`` (:func:`is_force_access_guard`).  ``tested_bits``
    lists the masks its ``Flags`` guards test.
    """
    guards = _guards_by_func(driver)
    # A dict used as an ordered set: O(1) membership, first-seen order kept.
    addrs: Dict[str, Dict[int, None]] = {}
    for ref in driver.prev_mode_refs:
        bucket = addrs.setdefault(ref.func, {})
        if ref.addr is not None:
            bucket.setdefault(ref.addr, None)
    out = []
    for func, bucket in addrs.items():
        bits, guarded = guards.get(func, (set(), False))
        out.append(Receiver(func, tuple(bucket), tuple(sorted(bits)), guarded))
    return tuple(out)
