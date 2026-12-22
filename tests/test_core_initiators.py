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


# --- Regressions: flags are read by position, never as an OR of every argument ---


def test_options_zero_is_not_an_initiator_even_with_odd_other_arguments():
    site = CallSite("Open", "IoCreateFileEx", (0x120089, 1, 1, 0x21), options=0)
    assert not is_initiator_shape(site)


def test_options_force_bit_makes_an_initiator():
    site = CallSite("Open", "IoCreateFileSpecifyDeviceObjectHint", (), options=0x101)
    assert is_initiator_shape(site)


def test_io_attach_device_in_options_is_not_obj_force():
    # IO_ATTACH_DEVICE (0x400) shares OBJ_FORCE_ACCESS_CHECK's value but lives in Options.
    site = CallSite("Open", "IoCreateFile", (), options=IO_FORCE_ACCESS_CHECK | 0x400)
    assert is_initiator_shape(site)
    (initiator,) = find_initiators(
        parse_driver({"call_sites": [{"func": "Open", "callee": "IoCreateFile", "options": 0x401}]})
    )
    assert initiator.forces_access_check and not initiator.has_obj_force


def test_obj_force_in_attributes_excludes_the_site():
    site = CallSite("Open", "IoCreateFile", (), options=1, obj_attributes=OBJ_FORCE_ACCESS_CHECK | 0x40)
    assert not is_initiator_shape(site)
    site = CallSite("Open", "IoCreateFile", (), options=1, obj_attributes=0x240)
    assert is_initiator_shape(site)


def test_attributes_alone_never_force_the_check():
    assert not is_initiator_shape(CallSite("Open", "IoCreateFile", (), obj_attributes=1))


def test_callees_without_an_options_parameter_are_never_initiators():
    for callee in ("ZwCreateFile", "NtCreateFile"):
        assert not is_initiator_shape(CallSite("Open", callee, (1,)))
        assert not is_initiator_shape(CallSite("Open", callee, (), options=1))


def test_positional_values_take_precedence_over_flag_args():
    driver = parse_driver(
        {"call_sites": [{"func": "Open", "callee": "IoCreateFileEx", "flag_args": [1], "options": 0x100}]}
    )
    assert find_initiators(driver) == ()


def test_fltcreatefile_family_reads_its_flags_argument():
    for callee in ("FltCreateFile", "FltCreateFileEx", "FltCreateFileEx2"):
        assert is_initiator_shape(CallSite("Open", callee, (), options=IO_FORCE_ACCESS_CHECK))


def test_bad_positional_values_are_warned():
    driver = parse_driver(
        {"call_sites": [{"func": "Open", "callee": "IoCreateFile", "options": "x", "obj_attributes": -1}]}
    )
    assert driver.truncated and driver.call_sites[0].options is None
    assert driver.call_sites[0].obj_attributes is None
