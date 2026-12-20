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
