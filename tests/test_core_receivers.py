"""Tests for the Receiver classifier."""

from __future__ import annotations

from ioctl_amm_pairing.core.model import SL_FORCE_ACCESS_CHECK, parse_driver
from ioctl_amm_pairing.core.receivers import find_receivers


def test_unguarded_handler_is_a_vulnerable_receiver():
    driver = parse_driver({"prev_mode_refs": [{"func": "Dispatch", "addr": 0x10}]})
    (receiver,) = find_receivers(driver)
    assert receiver.func == "Dispatch" and not receiver.guarded
    assert receiver.missing_guard == "SL_FORCE_ACCESS_CHECK"
    assert receiver.prev_mode_addrs == (0x10,)
    assert receiver.tested_bits == ()


def test_handler_that_cotests_the_bit_is_guarded():
    driver = parse_driver(
        {
            "prev_mode_refs": [{"func": "Dispatch"}],
            "guards": [{"func": "Dispatch", "bit_tested": SL_FORCE_ACCESS_CHECK}],
        }
    )
    (receiver,) = find_receivers(driver)
    assert receiver.guarded and receiver.missing_guard == ""
    assert receiver.tested_bits == (SL_FORCE_ACCESS_CHECK,)


def test_guard_of_another_bit_does_not_count():
    driver = parse_driver(
        {
            "prev_mode_refs": [{"func": "Dispatch"}],
            "guards": [{"func": "Dispatch", "bit_tested": 0x4}],
        }
    )
    (receiver,) = find_receivers(driver)
    assert not receiver.guarded
    assert receiver.tested_bits == (0x4,)


def test_bit_with_the_force_flag_set_among_others_counts_as_guarded():
    driver = parse_driver(
        {
            "prev_mode_refs": [{"func": "Dispatch"}],
            "guards": [{"func": "Dispatch", "bit_tested": 0x5}],
        }
    )
    (receiver,) = find_receivers(driver)
    assert receiver.guarded  # 0x5 & 0x1 is set


def test_functions_deduplicated_and_addrs_merged_in_order():
    driver = parse_driver(
        {
            "prev_mode_refs": [
                {"func": "A", "addr": 1},
                {"func": "B"},
                {"func": "A", "addr": 2},
                {"func": "A", "addr": 1},
            ]
        }
    )
    receivers = find_receivers(driver)
    assert [r.func for r in receivers] == ["A", "B"]
    assert receivers[0].prev_mode_addrs == (1, 2)
    assert receivers[1].prev_mode_addrs == ()


def test_guards_on_a_non_receiver_function_are_ignored():
    driver = parse_driver(
        {
            "prev_mode_refs": [{"func": "A"}],
            "guards": [{"func": "B", "bit_tested": 1}],
        }
    )
    (receiver,) = find_receivers(driver)
    assert receiver.func == "A" and not receiver.guarded


def test_no_receivers_when_empty():
    assert find_receivers(parse_driver({})) == ()


# --- Regressions: only a narrow SL_FORCE_ACCESS_CHECK test of Flags guards ---


def _guarded(guard):
    driver = parse_driver({"prev_mode_refs": [{"func": "Dispatch"}], "guards": [dict(guard, func="Dispatch")]})
    (receiver,) = find_receivers(driver)
    return receiver.guarded


def test_width_masks_do_not_guard():
    for mask in (0x03, 0x07, 0x0F, 0x7F, 0xFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF, (1 << 64) - 1):
        assert not _guarded({"bit_tested": mask}), hex(mask)


def test_narrow_masks_with_the_force_bit_guard():
    for mask in (0x01, 0x05, 0x11, 0x81):
        assert _guarded({"bit_tested": mask}), hex(mask)


def test_masks_above_the_flags_byte_do_not_guard():
    for mask in (0x101, 0x1001, 0x80000001):
        assert not _guarded({"bit_tested": mask}), hex(mask)


def test_control_byte_test_is_not_the_force_check():
    # IO_STACK_LOCATION.Control 0x01 is SL_PENDING_RETURNED, not SL_FORCE_ACCESS_CHECK.
    assert not _guarded({"bit_tested": 1, "field": "Control"})
    driver = parse_driver(
        {"prev_mode_refs": [{"func": "D"}], "guards": [{"func": "D", "bit_tested": 1, "field": "Control"}]}
    )
    assert find_receivers(driver)[0].tested_bits == ()


def test_test_bit_constant_is_a_bit_index():
    assert _guarded({"bit_tested": 0, "encoding": "bit_index"})
    assert not _guarded({"bit_tested": 1, "encoding": "bit_index"})
    assert not _guarded({"bit_tested": 64, "encoding": "bit_index"})
    driver = parse_driver(
        {"prev_mode_refs": [{"func": "D"}], "guards": [{"func": "D", "bit_tested": 3, "encoding": "bit_index"}]}
    )
    assert find_receivers(driver)[0].tested_bits == (0x8,)


def test_unknown_guard_encoding_or_field_is_skipped_with_a_warning():
    driver = parse_driver(
        {
            "prev_mode_refs": [{"func": "D"}],
            "guards": [
                {"func": "D", "bit_tested": 1, "encoding": "bits"},
                {"func": "D", "bit_tested": 1, "field": "Parameters"},
            ],
        }
    )
    assert driver.guards == () and driver.truncated
    assert any("encoding" in w for w in driver.warnings) and any("field" in w for w in driver.warnings)
    assert not find_receivers(driver)[0].guarded


def test_many_refs_on_one_function_are_deduplicated_in_order():
    # 20000 refs for one function: membership is O(1), so this stays linear.
    refs = [{"func": "Big", "addr": i} for i in range(20000)] + [{"func": "Big", "addr": 5}]
    driver = parse_driver({"prev_mode_refs": refs})
    (receiver,) = find_receivers(driver)
    assert receiver.prev_mode_addrs == tuple(range(20000))
