"""Classify call sites into Initiators by their forced-access-check flag shape.

An Initiator is a resolved call to one of :data:`~.model.INITIATOR_CALLEES`
whose observed flag mask forces the open to be access-checked against the
caller's mode but does not also carry ``OBJ_FORCE_ACCESS_CHECK``:

    mask & IO_FORCE_ACCESS_CHECK  and  not (mask & OBJ_FORCE_ACCESS_CHECK)

A call that opens with ``OBJ_FORCE_ACCESS_CHECK`` already forces the object
access check through the object manager, so it is not part of the mismatch
being hunted; one that forces the I/O-manager mode check without it is.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from .model import (
    IO_FORCE_ACCESS_CHECK,
    INITIATOR_CALLEES,
    OBJ_FORCE_ACCESS_CHECK,
    CallSite,
    DriverData,
)

__all__ = ("Initiator", "find_initiators", "is_initiator_shape")


@dataclass(frozen=True)
class Initiator:
    """A forced-access-check file-open call site."""

    func: str
    callee: str
    mask: int

    @property
    def forces_access_check(self) -> bool:
        return bool(self.mask & IO_FORCE_ACCESS_CHECK)

    @property
    def has_obj_force(self) -> bool:
        return bool(self.mask & OBJ_FORCE_ACCESS_CHECK)


def is_initiator_shape(site: CallSite) -> bool:
    """Whether ``site`` is a call to an open routine with the Initiator flag shape."""
    if site.callee not in INITIATOR_CALLEES:
        return False
    mask = site.mask
    return bool(mask & IO_FORCE_ACCESS_CHECK) and not (mask & OBJ_FORCE_ACCESS_CHECK)


def find_initiators(driver: DriverData) -> Tuple[Initiator, ...]:
    """Every call site of ``driver`` with the Initiator flag shape, de-duplicated by (func, callee, mask).

    Order follows the call sites as supplied, so the result is deterministic.
    """
    seen = set()
    out = []
    for site in driver.call_sites:
        if not is_initiator_shape(site):
            continue
        key = (site.func, site.callee, site.mask)
        if key in seen:
            continue
        seen.add(key)
        out.append(Initiator(site.func, site.callee, site.mask))
    return tuple(out)
