"""Tests for the reachability closure and the Initiator x Receiver cross-join."""

from __future__ import annotations

from ioctl_amm_pairing.core.crossjoin import (
    analyze,
    cross_join,
    reachable_from,
    reachable_set,
)
from ioctl_amm_pairing.core.initiators import find_initiators
from ioctl_amm_pairing.core.model import IO_FORCE_ACCESS_CHECK, Limits, parse_driver
from ioctl_amm_pairing.core.receivers import find_receivers

FORCE = IO_FORCE_ACCESS_CHECK


def _doc(reachability=None):
    doc = {
        "call_sites": [
            {"func": "Open", "callee": "IoCreateFileEx", "flag_args": [FORCE]},
            {"func": "Lonely", "callee": "IoCreateFile", "flag_args": [FORCE]},
        ],
        "prev_mode_refs": [{"func": "Dispatch"}, {"func": "Safe"}],
        "guards": [{"func": "Safe", "bit_tested": 1}],
        "call_graph": {"DriverEntry": ["Open", "Dispatch"], "Open": ["Dispatch"]},
    }
    if reachability is not None:
        doc["reachability"] = reachability
    return doc


def test_reachable_from_includes_roots_and_closure():
    graph = {"a": ("b",), "b": ("c",)}
    assert reachable_from(["a"], graph, Limits()) == frozenset({"a", "b", "c"})
    assert reachable_from(["c"], graph, Limits()) == frozenset({"c"})


def test_reachable_from_is_bounded_by_the_node_cap():
    graph = {"a": ("b",), "b": ("c",), "c": ("d",)}
    reached = reachable_from(["a"], graph, Limits(max_graph_nodes=2))
    assert len(reached) <= 2


def test_reachable_from_stops_adding_roots_at_the_cap():
    reached = reachable_from(["a", "b", "c"], {}, Limits(max_graph_nodes=2))
    assert len(reached) == 2


def test_reachable_set_uses_reachability_endpoints_as_roots():
    driver = parse_driver(_doc(reachability=[{"from": "DriverEntry", "to": "Dispatch"}]))
    reached = reachable_set(driver)
    assert "DriverEntry" in reached and "Dispatch" in reached
    assert "Lonely" not in reached


def test_reachable_set_without_edges_covers_every_function():
    driver = parse_driver(_doc())
    reached = reachable_set(driver)
    assert {"Open", "Lonely", "Dispatch", "Safe", "DriverEntry"} <= reached


def test_direct_pairing_when_a_call_path_connects_the_functions():
    driver = parse_driver(_doc(reachability=[{"from": "DriverEntry", "to": "Open"}, ["DriverEntry", "Dispatch"]]))
    result = cross_join(driver, find_initiators(driver), find_receivers(driver))
    assert len(result.pairings) == 1
    pairing = result.pairings[0]
    assert pairing.initiator.func == "Open" and pairing.receiver.func == "Dispatch"
    assert pairing.direct and pairing.missing_guard == "SL_FORCE_ACCESS_CHECK"


def test_indirect_pairing_when_both_reachable_but_no_directed_path():
    doc = {
        "call_sites": [{"func": "Open", "callee": "IoCreateFileEx", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "Dispatch"}],
        "call_graph": {"DriverEntry": ["Open", "Dispatch"]},
        "reachability": [{"from": "DriverEntry", "to": "Open"}, {"from": "DriverEntry", "to": "Dispatch"}],
    }
    driver = parse_driver(doc)
    result = cross_join(driver, find_initiators(driver), find_receivers(driver))
    assert len(result.pairings) == 1 and not result.pairings[0].direct


def test_guarded_receivers_are_excluded_from_pairings():
    driver = parse_driver(_doc())
    result = cross_join(driver, find_initiators(driver), find_receivers(driver))
    assert all(p.receiver.func != "Safe" for p in result.pairings)
    assert any(r.func == "Safe" and r.guarded for r in result.receivers)
    assert len(result.vulnerable_receivers) == 1


def test_unreachable_initiator_is_not_paired():
    driver = parse_driver(_doc(reachability=[{"from": "DriverEntry", "to": "Dispatch"}, ["DriverEntry", "Open"]]))
    result = cross_join(driver, find_initiators(driver), find_receivers(driver))
    assert all(p.initiator.func != "Lonely" for p in result.pairings)


def test_self_pairing_is_direct():
    doc = {
        "call_sites": [{"func": "Both", "callee": "IoCreateFileEx", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "Both"}],
    }
    driver = parse_driver(doc)
    result = cross_join(driver, find_initiators(driver), find_receivers(driver))
    assert len(result.pairings) == 1 and result.pairings[0].direct


def test_analyze_end_to_end():
    result = analyze(_doc())
    assert not result.empty
    assert len(result.initiators) == 2 and len(result.vulnerable_receivers) == 1


def test_analyze_empty_result():
    result = analyze({})
    assert result.empty and result.pairings == ()


def test_max_pairings_cap_truncates_and_warns():
    doc = {
        "call_sites": [
            {"func": "O1", "callee": "IoCreateFile", "flag_args": [FORCE]},
            {"func": "O2", "callee": "IoCreateFile", "flag_args": [FORCE]},
        ],
        "prev_mode_refs": [{"func": "D1"}, {"func": "D2"}],
    }
    result = analyze(doc, Limits(max_pairings=1))
    assert len(result.pairings) == 1 and result.truncated
    assert any("pairings" in w for w in result.warnings)


def test_max_initiators_cap():
    doc = {
        "call_sites": [
            {"func": "O1", "callee": "IoCreateFile", "flag_args": [FORCE]},
            {"func": "O2", "callee": "IoCreateFile", "flag_args": [FORCE]},
        ],
        "prev_mode_refs": [{"func": "D1"}],
    }
    result = analyze(doc, Limits(max_initiators=1))
    assert result.truncated
    assert any("initiators" in w for w in result.warnings)
    assert len({p.initiator.func for p in result.pairings}) == 1


def test_max_receivers_cap():
    doc = {
        "call_sites": [{"func": "O1", "callee": "IoCreateFile", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "D1"}, {"func": "D2"}],
    }
    result = analyze(doc, Limits(max_receivers=1))
    assert result.truncated
    assert any("receivers" in w for w in result.warnings)
    assert len({p.receiver.func for p in result.pairings}) == 1


def test_parser_warnings_flow_into_the_result():
    doc = {"call_sites": [{"func": "a", "callee": "IoCreateFile", "flag_args": ["bad"]}]}
    result = analyze(doc)
    assert result.truncated and result.warnings


# --- Robustness regressions (bounded closure work, no silent all-clear) ---


def test_cut_reachable_set_is_not_a_silent_all_clear():
    # With more distinct functions than the node cap, the reachable closure is
    # cut.  A cut must surface as a warning + truncated, never a clean
    # "0 pairings, not truncated" that the report would print as a final answer.
    limits = Limits(max_graph_nodes=5)
    doc = {
        "call_sites": [{"func": f"pad_{i}", "callee": "memcpy"} for i in range(10)]
        + [{"func": "Initiator", "callee": "IoCreateFile", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "Receiver", "addr": 1}],
        "call_graph": {},
    }
    result = analyze(doc, limits)
    assert len(result.reachable) <= 5
    assert result.truncated
    assert any("reachable-function set" in w for w in result.warnings)


def test_closure_work_is_bounded_regardless_of_initiator_count():
    # A dense core plus many initiators each pointing into it is the pathological
    # shape: the old code ran one full BFS per distinct initiator (O(inits * E)).
    # The shared closure budget must cap the total edge work.  We assert that
    # functionally, through a tiny budget, not by a clock (per the suite's
    # no-time-assert rule): the run still completes, every pairing is produced,
    # and the exhausted budget is reported rather than silently hidden.
    core = [f"c_{i}" for i in range(40)]
    cg = {n: [c for c in core if c != n] for n in core}
    cg["c_0"].append("recv")
    inits = 200
    for k in range(inits):
        cg[f"init_{k}"] = ["c_0"]
    doc = {
        "call_sites": [
            {"func": f"init_{k}", "callee": "IoCreateFile", "flag_args": [FORCE]} for k in range(inits)
        ],
        "prev_mode_refs": [{"func": "recv", "addr": 1}],
        "call_graph": cg,
    }
    result = analyze(doc, Limits(max_closure_work=500))
    assert len(result.pairings) == inits
    assert result.truncated
    assert any("budget" in w for w in result.warnings)


def test_smaller_side_keeps_direct_accurate_for_many_initiators_one_receiver():
    # The finding's exact shape (many initiators, one receiver in the core).
    # With the backward-from-receiver closure this needs a single traversal and
    # the direct flag stays correct under a generous budget.
    core = [f"c_{i}" for i in range(20)]
    cg = {n: [c for c in core if c != n] for n in core}
    inits = 300
    for k in range(inits):
        cg[f"init_{k}"] = ["c_0"]
    cg["c_0"].append("recv")
    doc = {
        "call_sites": [
            {"func": f"init_{k}", "callee": "IoCreateFile", "flag_args": [FORCE]} for k in range(inits)
        ],
        "prev_mode_refs": [{"func": "recv", "addr": 1}],
        "call_graph": cg,
    }
    result = analyze(doc)
    assert len(result.pairings) == inits
    assert not result.truncated
    # init_k -> c_0 -> ... -> recv, so every pairing is a direct path.
    assert all(p.direct for p in result.pairings)


def test_cross_join_stops_when_cancelled():
    doc = {
        "call_sites": [
            {"func": f"O{i}", "callee": "IoCreateFile", "flag_args": [FORCE]} for i in range(50)
        ],
        "prev_mode_refs": [{"func": f"D{i}"} for i in range(50)],
    }
    driver = parse_driver(doc)
    # Cancel immediately: no pairings should be produced.
    result = cross_join(
        driver, find_initiators(driver), find_receivers(driver), should_cancel=lambda: True
    )
    assert result.pairings == ()


def test_reachable_from_wrapper_still_returns_a_set():
    graph = {"a": ("b",), "b": ("c",)}
    assert reachable_from(["a"], graph, Limits()) == frozenset({"a", "b", "c"})


# --- Regressions: no silent truncation in the cross-join ---


def test_backward_closure_keeps_every_caller_of_a_receiver():
    # Five initiators call one receiver; the per-node cap is 2.  The backward
    # closure (one receiver, five initiators) must still see every caller, so
    # every pairing is direct and the result is not truncated.
    inits = [f"init_{k}" for k in range(5)]
    doc = {
        "call_sites": [{"func": f, "callee": "IoCreateFile", "flag_args": [FORCE]} for f in inits],
        "prev_mode_refs": [{"func": "recv"}],
        "call_graph": {f: ["recv"] for f in inits},
    }
    result = analyze(doc, Limits(max_edges_per_node=2))
    assert len(result.pairings) == 5
    assert all(p.direct for p in result.pairings)
    assert not result.truncated


def test_reachability_edges_dropped_at_the_node_cap_are_reported():
    doc = {
        "call_sites": [{"func": "A", "callee": "IoCreateFile", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "R"}],
        "call_graph": {"A": ["x", "y"]},
        "reachability": [["A", "R"]],
    }
    result = analyze(doc, Limits(max_edges_per_node=2))
    assert result.truncated
    assert any("at least 1 edges were dropped" in w for w in result.warnings)


def test_no_drop_warning_when_nothing_is_dropped():
    doc = {"call_graph": {"A": ["x"]}, "reachability": [["A", "x"]]}
    result = analyze(doc, Limits(max_edges_per_node=2))
    assert not result.truncated and not any("dropped" in w for w in result.warnings)


def _many_pairs_doc(n=5):
    return {
        "call_sites": [{"func": f"O{i}", "callee": "IoCreateFile", "flag_args": [FORCE]} for i in range(n)],
        "prev_mode_refs": [{"func": f"D{i}"} for i in range(n)],
    }


def _cancel_after(calls):
    state = {"n": 0}

    def should_cancel():
        state["n"] += 1
        return state["n"] > calls

    return should_cancel


def test_cancel_in_the_pairing_loop_marks_the_result_partial():
    driver = parse_driver(_many_pairs_doc())
    # Let the reachable closure finish (one poll per queued node), then cancel.
    polls = len(driver.functions()) + 2
    result = cross_join(driver, find_initiators(driver), find_receivers(driver), should_cancel=_cancel_after(polls))
    assert result.truncated
    assert 0 < len(result.pairings) < 25
    assert any("analysis cancelled; results are partial" in w for w in result.warnings)
    assert any(f"at least {len(result.pairings)} pairings" in w for w in result.warnings)


def test_cancel_in_the_reachable_closure_has_its_own_message():
    driver = parse_driver(_many_pairs_doc())
    result = cross_join(driver, find_initiators(driver), find_receivers(driver), should_cancel=lambda: True)
    assert result.pairings == () and result.truncated
    assert any("cancelled while computing the reachable-function set" in w for w in result.warnings)
    assert not any("reached the cap" in w for w in result.warnings)


def test_cancel_inside_a_direct_closure_is_reported():
    # One receiver, so direct is computed by one backward closure that walks a
    # chain; cancel fires inside it, after the reachable set is complete.
    chain = [f"c{i}" for i in range(30)]
    graph = {chain[i]: [chain[i + 1]] for i in range(len(chain) - 1)}
    graph[chain[-1]] = ["recv"]
    doc = {
        "call_sites": [{"func": chain[0], "callee": "IoCreateFile", "flag_args": [FORCE]},
                       {"func": "other", "callee": "IoCreateFile", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "recv"}],
        "call_graph": graph,
    }
    driver = parse_driver(doc)
    polls = len(driver.functions()) + 1 + 5
    result = cross_join(driver, find_initiators(driver), find_receivers(driver), should_cancel=_cancel_after(polls))
    assert result.truncated
    assert any("analysis cancelled" in w for w in result.warnings)
    assert not any("budget" in w for w in result.warnings)


def test_analyze_passes_should_cancel_and_reports_it():
    result = analyze(_many_pairs_doc(), should_cancel=lambda: True)
    assert result.truncated and any("cancelled" in w for w in result.warnings)
