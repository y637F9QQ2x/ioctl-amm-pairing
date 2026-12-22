"""Classify call sites into Initiators by their forced-access-check flag shape.

An Initiator is a resolved call to one of :data:`~.model.INITIATOR_CALLEES`
whose observed flag mask forces the open to be access-checked against the
caller's mode but does not also carry ``OBJ_FORCE_ACCESS_CHECK``:

    Options & IO_FORCE_ACCESS_CHECK  and  not (Attributes & OBJ_FORCE_ACCESS_CHECK)

``IO_FORCE_ACCESS_CHECK`` is read only from the ``Options`` argument and
``OBJ_FORCE_ACCESS_CHECK`` only from ``OBJECT_ATTRIBUTES.Attributes`` when the
call site carries them by position.  A callee with no ``Options`` parameter
(``ZwCreateFile``, ``NtCreateFile``; see :data:`~.model.OPTIONS_PARAM_INDEX`) is
never an Initiator.  A site that carries only the older positionless
``flag_args`` is classified on their OR.

A call that opens with ``OBJ_FORCE_ACCESS_CHECK`` already forces the object
access check through the object manager, so it is not part of the mismatch
being hunted; one that forces the I/O-manager mode check without it is.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from .model import (
    IO_FORCE_ACCESS_CHECK,
    INITIATOR_CALLEES,
    OBJ_FORCE_ACCESS_CHECK,
    OPTIONS_PARAM_INDEX,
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
    options: Optional[int] = None
    obj_attributes: Optional[int] = None

    @property
    def _positional(self) -> bool:
        return self.options is not None or self.obj_attributes is not None

    @property
    def forces_access_check(self) -> bool:
        if self._positional:
            return bool((self.options or 0) & IO_FORCE_ACCESS_CHECK)
        return bool(self.mask & IO_FORCE_ACCESS_CHECK)

    @property
    def has_obj_force(self) -> bool:
        if self._positional:
            return bool((self.obj_attributes or 0) & OBJ_FORCE_ACCESS_CHECK)
        return bool(self.mask & OBJ_FORCE_ACCESS_CHECK)


def is_initiator_shape(site: CallSite) -> bool:
    """Whether ``site`` is a call to an open routine with the Initiator flag shape."""
    if site.callee not in INITIATOR_CALLEES or site.callee not in OPTIONS_PARAM_INDEX:
        return False
    if site.positional:
        forces = site.options is not None and bool(site.options & IO_FORCE_ACCESS_CHECK)
        obj_force = site.obj_attributes is not None and bool(site.obj_attributes & OBJ_FORCE_ACCESS_CHECK)
        return forces and not obj_force
    mask = site.mask
    return bool(mask & IO_FORCE_ACCESS_CHECK) and not (mask & OBJ_FORCE_ACCESS_CHECK)


def _site_mask(site: CallSite) -> int:
    if site.positional:
        return (site.options or 0) | (site.obj_attributes or 0)
    return site.mask


def find_initiators(driver: DriverData) -> Tuple[Initiator, ...]:
    """Every call site of ``driver`` with the Initiator flag shape, de-duplicated by (func, callee, flags).

    Order follows the call sites as supplied, so the result is deterministic.
    """
    seen = set()
    out = []
    for site in driver.call_sites:
        if not is_initiator_shape(site):
            continue
        mask = _site_mask(site)
        key = (site.func, site.callee, mask, site.options, site.obj_attributes)
        if key in seen:
            continue
        seen.add(key)
        out.append(Initiator(site.func, site.callee, mask, site.options, site.obj_attributes))
    return tuple(out)
