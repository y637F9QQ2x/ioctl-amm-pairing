"""Tests for the Initiator classifier."""

from __future__ import annotations

from ioctl_amm_pairing.core.initiators import Initiator, find_initiators, is_initiator_shape
from ioctl_amm_pairing.core.model import (
    IO_FORCE_ACCESS_CHECK,
    OBJ_FORCE_ACCESS_CHECK,
    CallSite,
    parse_driver,
)


def _driver(sites):
    return parse_driver({"call_sites": sites})


def test_forced_open_without_obj_force_is_an_initiator():
    site = CallSite("Open", "IoCreateFileEx", (IO_FORCE_ACCESS_CHECK,))
    assert is_initiator_shape(site)


def test_non_open_callee_is_not_an_initiator():
    site = CallSite("Open", "memcpy", (IO_FORCE_ACCESS_CHECK,))
    assert not is_initiator_shape(site)


def test_open_without_the_force_bit_is_not_an_initiator():
    site = CallSite("Open", "IoCreateFile", (0x100,))
    assert not is_initiator_shape(site)


def test_open_with_obj_force_is_excluded():
    site = CallSite("Open", "IoCreateFile", (IO_FORCE_ACCESS_CHECK | OBJ_FORCE_ACCESS_CHECK,))
    assert not is_initiator_shape(site)


def test_find_initiators_filters_and_builds_objects():
    driver = _driver(
        [
            {"func": "Open", "callee": "IoCreateFileEx", "flag_args": [IO_FORCE_ACCESS_CHECK]},
            {"func": "Other", "callee": "IoCreateFile", "flag_args": [OBJ_FORCE_ACCESS_CHECK | IO_FORCE_ACCESS_CHECK]},
            {"func": "Plain", "callee": "memcpy", "flag_args": [IO_FORCE_ACCESS_CHECK]},
        ]
    )
    initiators = find_initiators(driver)
    assert initiators == (Initiator("Open", "IoCreateFileEx", IO_FORCE_ACCESS_CHECK),)
    assert initiators[0].forces_access_check and not initiators[0].has_obj_force


def test_find_initiators_deduplicates():
    driver = _driver(
        [
            {"func": "Open", "callee": "IoCreateFile", "flag_args": [IO_FORCE_ACCESS_CHECK]},
            {"func": "Open", "callee": "IoCreateFile", "flag_args": [IO_FORCE_ACCESS_CHECK]},
        ]
    )
    assert len(find_initiators(driver)) == 1


def test_initiator_has_obj_force_property():
    site = CallSite("Open", "IoCreateFile", (OBJ_FORCE_ACCESS_CHECK | IO_FORCE_ACCESS_CHECK,))
    initiator = Initiator(site.func, site.callee, site.mask)
    assert initiator.has_obj_force and initiator.forces_access_check


def test_no_initiators_when_empty():
    assert find_initiators(parse_driver({})) == ()
