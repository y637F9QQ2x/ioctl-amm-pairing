"""Tests for the bounded driver-document parser."""

from __future__ import annotations

import pytest

from ioctl_amm_pairing.core.errors import LimitError, ParseError
from ioctl_amm_pairing.core.model import (
    IO_FORCE_ACCESS_CHECK,
    OBJ_FORCE_ACCESS_CHECK,
    CallSite,
    DriverData,
    Guard,
    Limits,
    PrevModeRef,
    parse_driver,
)


def _full_doc():
    return {
        "call_sites": [
            {"func": "Open", "callee": "IoCreateFileEx", "flag_args": [IO_FORCE_ACCESS_CHECK]},
            {"func": "Open2", "callee": "IoCreateFile", "flag_args": IO_FORCE_ACCESS_CHECK},
        ],
        "prev_mode_refs": [{"func": "Dispatch", "addr": 0x1000}, {"func": "Dispatch2"}],
        "guards": [{"func": "Dispatch", "bit_tested": 1}],
        "call_graph": {"DriverEntry": ["Open", "Dispatch"], "Open": ["IoCreateFileEx"]},
        "reachability": [{"from": "DriverEntry", "to": "Dispatch"}, ["DriverEntry", "Open"]],
    }


def test_parses_a_full_document():
    driver = parse_driver(_full_doc())
    assert not driver.truncated and driver.warnings == ()
    assert driver.call_sites[0] == CallSite("Open", "IoCreateFileEx", (IO_FORCE_ACCESS_CHECK,))
    assert driver.call_sites[1].flags == (IO_FORCE_ACCESS_CHECK,)  # a scalar flag becomes a 1-tuple
    assert driver.prev_mode_refs == (PrevModeRef("Dispatch", 0x1000), PrevModeRef("Dispatch2", None))
    assert driver.guards == (Guard("Dispatch", 1),)
    assert driver.call_graph["DriverEntry"] == ("Open", "Dispatch")
    assert driver.reachability == (("DriverEntry", "Dispatch"), ("DriverEntry", "Open"))


def test_callsite_mask_is_the_or_of_flags():
    site = CallSite("f", "IoCreateFile", (0x1, 0x400, 0x1))
    assert site.mask == (0x1 | 0x400)
    assert CallSite("f", "g", ()).mask == 0


def test_empty_document_is_allowed():
    driver = parse_driver({})
    assert driver == DriverData()
    assert driver.functions() == ()


def test_missing_keys_default_to_empty():
    driver = parse_driver({"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": []}]})
    assert driver.prev_mode_refs == () and driver.guards == () and driver.call_graph == {}


@pytest.mark.parametrize("value", [None, 5, "x", [1, 2], (1,)])
def test_non_mapping_document_raises(value):
    with pytest.raises(ParseError):
        parse_driver(value)


@pytest.mark.parametrize("key", ["call_sites", "prev_mode_refs", "guards", "reachability"])
def test_wrong_container_type_for_a_list_key_raises(key):
    with pytest.raises(ParseError):
        parse_driver({key: "not a list"})


def test_string_is_not_accepted_as_a_list():
    with pytest.raises(ParseError):
        parse_driver({"call_sites": "abc"})


def test_call_graph_must_be_a_mapping():
    with pytest.raises(ParseError):
        parse_driver({"call_graph": ["a", "b"]})


def test_bad_call_site_entries_are_skipped_with_warnings():
    driver = parse_driver(
        {
            "call_sites": [
                "not a dict",
                {"func": 5, "callee": "IoCreateFile"},
                {"func": "a", "callee": ""},
                {"func": "a", "callee": "IoCreateFile", "flag_args": [1]},
            ]
        }
    )
    assert len(driver.call_sites) == 1
    assert driver.truncated and len(driver.warnings) >= 3


def test_name_rules_reject_empty_control_and_overlong():
    limits = Limits(max_name_length=4)
    driver = parse_driver(
        {
            "call_sites": [
                {"func": "ab\ncd", "callee": "Io", "flag_args": [1]},
                {"func": "toolongname", "callee": "Io", "flag_args": [1]},
                {"func": "ok", "callee": "Io", "flag_args": [1]},
            ]
        },
        limits,
    )
    assert [site.func for site in driver.call_sites] == ["ok"]
    assert driver.truncated


def test_flag_values_are_validated():
    driver = parse_driver(
        {
            "call_sites": [
                {"func": "a", "callee": "IoCreateFile", "flag_args": [1, True, -1, (1 << 64), "x", 2]},
            ]
        }
    )
    assert driver.call_sites[0].flags == (1, 2)
    assert driver.truncated


def test_flag_args_wrong_type_is_warned():
    driver = parse_driver({"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": {"a": 1}}]})
    assert driver.call_sites[0].flags == ()
    assert driver.truncated


def test_flags_over_cap_are_bounded():
    limits = Limits(max_flags_per_site=2)
    driver = parse_driver(
        {"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": [1, 2, 4, 8]}]}, limits
    )
    assert driver.call_sites[0].flags == (1, 2)
    assert driver.truncated


def test_prev_mode_addr_validation():
    driver = parse_driver({"prev_mode_refs": [{"func": "a", "addr": -3}, {"func": "b", "addr": 16}]})
    assert driver.prev_mode_refs[0] == PrevModeRef("a", None)
    assert driver.prev_mode_refs[1] == PrevModeRef("b", 16)


def test_guard_requires_a_valid_bit():
    driver = parse_driver({"guards": [{"func": "a", "bit_tested": "x"}, {"func": "a", "bit_tested": 1}]})
    assert driver.guards == (Guard("a", 1),)
    assert driver.truncated


def test_call_graph_merges_duplicate_callers_and_callees():
    driver = parse_driver({"call_graph": {"a": ["b", "b", "c", 5, ""]}})
    assert driver.call_graph == {"a": ("b", "c")}
    assert driver.truncated  # the 5 and "" callees were warned about


def test_call_graph_key_must_be_a_name():
    driver = parse_driver({"call_graph": {"": ["b"], "a": ["b"]}})
    assert "a" in driver.call_graph and "" not in driver.call_graph


def test_call_graph_bad_value_is_skipped_not_fatal():
    # A single call-graph node whose edge-list value is the wrong type is one
    # malformed per-node entry, not a document-level error: it is skipped with a
    # warning and every valid node is kept (matches the parse_driver contract
    # that individual bad entries degrade rather than reject the whole document).
    driver = parse_driver({"call_graph": {"good": ["x"], "bad": "oops"}})
    assert driver.call_graph == {"good": ("x",)}
    assert driver.truncated and any("bad" in w for w in driver.warnings)


def test_call_graph_top_level_wrong_container_still_raises():
    # The top-level call_graph container (not a per-node value) must be a mapping.
    with pytest.raises(ParseError):
        parse_driver({"call_graph": ["a", "b"]})


def test_call_graph_none_edge_list_is_an_empty_node():
    # A node present with a null edge list is a known function with no edges, not
    # an error; it is kept with an empty tuple and raises no warning.
    driver = parse_driver({"call_graph": {"a": None, "b": ["c"]}})
    assert driver.call_graph == {"a": (), "b": ("c",)}
    assert not driver.truncated


def test_reachability_rejects_malformed_entries():
    driver = parse_driver(
        {"reachability": [{"from": "a", "to": "b"}, ["a"], 5, {"from": "a"}, ["a", "b"], ["a", "b"]]}
    )
    assert driver.reachability == (("a", "b"),)
    assert driver.truncated


def test_reachability_list_entry_names_validated():
    driver = parse_driver({"reachability": [[1, "b"], ["a", 2]]})
    assert driver.reachability == ()
    assert driver.truncated


def test_caps_truncate_each_section():
    limits = Limits(
        max_call_sites=1,
        max_prev_mode_refs=1,
        max_guards=1,
        max_graph_nodes=1,
        max_reachability=1,
    )
    doc = {
        "call_sites": [{"func": f"f{i}", "callee": "IoCreateFile", "flag_args": [1]} for i in range(3)],
        "prev_mode_refs": [{"func": f"p{i}"} for i in range(3)],
        "guards": [{"func": f"g{i}", "bit_tested": 1} for i in range(3)],
        "call_graph": {f"n{i}": ["x"] for i in range(3)},
        "reachability": [[f"a{i}", "b"] for i in range(3)],
    }
    driver = parse_driver(doc, limits)
    assert len(driver.call_sites) == 1 and len(driver.prev_mode_refs) == 1
    assert len(driver.guards) == 1 and len(driver.call_graph) == 1 and len(driver.reachability) == 1
    assert driver.truncated


def test_edges_per_node_cap():
    limits = Limits(max_edges_per_node=2)
    driver = parse_driver({"call_graph": {"a": ["b", "c", "d"]}}, limits)
    assert driver.call_graph["a"] == ("b", "c")
    assert driver.truncated


def test_warnings_are_capped_with_a_suppression_notice():
    limits = Limits(max_warnings=2)
    driver = parse_driver({"guards": [{"func": "a", "bit_tested": "x"} for _ in range(10)]}, limits)
    assert len(driver.warnings) == 3
    assert driver.warnings[-1] == "additional warnings were suppressed"


def test_oversized_document_raises_limit_error():
    limits = Limits(
        max_call_sites=1,
        max_prev_mode_refs=1,
        max_guards=1,
        max_graph_nodes=1,
        max_reachability=1,
    )
    doc = {"call_sites": [{"func": "f", "callee": "IoCreateFile"} for _ in range(100)]}
    with pytest.raises(LimitError):
        parse_driver(doc, limits)


def test_functions_lists_every_mentioned_name_in_first_seen_order():
    driver = parse_driver(
        {
            "call_sites": [{"func": "A", "callee": "IoCreateFile", "flag_args": [1]}],
            "prev_mode_refs": [{"func": "B"}],
            "guards": [{"func": "C", "bit_tested": 1}],
            "call_graph": {"D": ["E"]},
            "reachability": [["F", "G"]],
        }
    )
    assert driver.functions() == ("A", "B", "C", "D", "E", "F", "G")


@pytest.mark.parametrize("field", ["max_call_sites", "max_pairings", "max_name_length"])
@pytest.mark.parametrize("bad", [0, -1, 1.5, True])
def test_limits_reject_non_positive_values(field, bad):
    with pytest.raises(ValueError):
        Limits(**{field: bad})


def test_default_constants():
    assert IO_FORCE_ACCESS_CHECK == 0x01 and OBJ_FORCE_ACCESS_CHECK == 0x400


# --- Bounded-iteration regressions (parse work must not scale with list length) ---


def test_all_duplicate_callees_are_bounded_and_warn():
    # A node whose edge list is one value repeated many times must not be walked
    # end to end: the bounded iterator examines at most max_edges_per_node items,
    # keeps the single distinct edge, and records a (non-silent) truncation.
    limits = Limits(max_edges_per_node=8)
    driver = parse_driver({"call_graph": {"a": ["dup"] * 1000}}, limits)
    assert driver.call_graph == {"a": ("dup",)}
    assert driver.truncated and driver.warnings


def test_all_invalid_callees_are_bounded_and_warn():
    # An all-invalid (non-name) edge list must stop at the examination cap rather
    # than iterating the whole attacker-controlled list.
    limits = Limits(max_edges_per_node=8)
    driver = parse_driver({"call_graph": {"f": [12345] * 1000}}, limits)
    assert driver.call_graph.get("f", ()) == ()
    assert driver.truncated and driver.warnings


def test_all_invalid_flag_args_are_bounded_and_warn():
    # An all-non-integer flag_args list must stop at max_flags_per_site examined.
    limits = Limits(max_flags_per_site=4)
    driver = parse_driver(
        {"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": [None] * 1000}]}, limits
    )
    assert driver.call_sites[0].flags == ()
    assert driver.truncated and any("flag_args" in w for w in driver.warnings)


def test_bounded_iterator_examines_at_most_the_cap():
    # Directly pin the examination-count guarantee: the parser must not visit
    # more than the cap of items even when none of them are kept.  A sentinel
    # sequence counts how many items the parser pulled.
    class _CountingList(list):
        def __init__(self, length):
            super().__init__()
            self.length = length
            self.examined = 0

        def __iter__(self):
            for _i in range(self.length):
                self.examined += 1
                yield None  # every item is invalid (not an integer)

    seq = _CountingList(10_000_000)
    limits = Limits(max_flags_per_site=16)
    parse_driver(
        {"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": seq}]}, limits
    )
    # At most one item past the cap is pulled before the iterator stops.
    assert seq.examined <= limits.max_flags_per_site + 1


def test_max_document_bytes_is_gone():
    # The dead/misleading byte cap was removed; no field claims a byte limit.
    assert not hasattr(Limits(), "max_document_bytes")


# --- Collector notes merged into the result ---


def test_collector_warnings_and_truncated_are_merged():
    driver = parse_driver({"warnings": ["at least 3 functions had no readable High Level IL"], "truncated": True})
    assert driver.truncated and driver.warnings == ("at least 3 functions had no readable High Level IL",)


def test_collector_truncated_alone_marks_the_result():
    assert parse_driver({"truncated": True}).truncated
    assert not parse_driver({"truncated": False, "warnings": []}).truncated


def test_malformed_collector_notes_are_warned():
    driver = parse_driver({"warnings": "oops", "truncated": "yes"})
    assert driver.truncated and len(driver.warnings) == 2
    driver = parse_driver({"warnings": [1, "ok"]})
    assert driver.truncated and "ok" in driver.warnings


def test_collector_warnings_are_bounded():
    limits = Limits(max_warnings=2, max_name_length=8)
    driver = parse_driver({"warnings": ["a" * 50] * 100}, limits)
    assert len(driver.warnings) <= limits.max_warnings + 1
    assert all(len(w) <= 80 for w in driver.warnings)
