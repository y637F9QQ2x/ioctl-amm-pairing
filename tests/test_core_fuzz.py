"""Seeded fuzzing of the core.

Each test runs at least 2000 iterations from a fixed seed, so failures are
reproducible.  Malformed input may only raise the core's own errors
(:class:`AmmError` and its subclasses); results must satisfy the stated
invariants and every cap must bound the output.
"""

from __future__ import annotations

import random

from ioctl_amm_pairing.core.crossjoin import AmmResult, analyze
from ioctl_amm_pairing.core.errors import AmmError
from ioctl_amm_pairing.core.model import (
    IO_FORCE_ACCESS_CHECK,
    OBJ_FORCE_ACCESS_CHECK,
    CallSite,
    Guard,
    Limits,
    PrevModeRef,
    parse_driver,
)
from ioctl_amm_pairing.core.report import markdown_report, summary_line, text_report

ITERATIONS = 2000
SEED = 0xA33

_NAMES = ["DriverEntry", "Open", "Dispatch", "Safe", "Lonely", "A", "B", "", "x\ny", "n" * 600, "ns::f"]
_CALLEES = ["IoCreateFile", "IoCreateFileEx", "FltCreateFileEx2", "memcpy", "ZwCreateFile", ""]
_FLAGS = [
    IO_FORCE_ACCESS_CHECK,
    OBJ_FORCE_ACCESS_CHECK,
    IO_FORCE_ACCESS_CHECK | OBJ_FORCE_ACCESS_CHECK,
    0,
    0x100,
    1 << 70,
    -1,
    True,
    "bad",
]


def _value(r: random.Random):
    choice = r.randrange(8)
    if choice == 0:
        return r.choice(_NAMES)
    if choice == 1:
        return r.randrange(-5, 1 << 20)
    if choice == 2:
        return r.choice([None, True, False, 1.5, "x", b"y"])
    if choice == 3:
        return [r.choice(_NAMES) for _ in range(r.randrange(4))]
    if choice == 4:
        return {"func": r.choice(_NAMES), "callee": r.choice(_CALLEES), "flag_args": _flag_args(r)}
    if choice == 5:
        return {"func": r.choice(_NAMES), "addr": r.choice([None, 0x10, -1, 1 << 80])}
    if choice == 6:
        return {"func": r.choice(_NAMES), "bit_tested": r.choice(_FLAGS)}
    return {"from": r.choice(_NAMES), "to": r.choice(_NAMES)}


def _flag_args(r: random.Random):
    kind = r.randrange(4)
    if kind == 0:
        return [r.choice(_FLAGS) for _ in range(r.randrange(4))]
    if kind == 1:
        return r.choice(_FLAGS)
    if kind == 2:
        return r.choice([None, "x", {"a": 1}])
    return []


def _doc(r: random.Random):
    doc = {}
    if r.random() < 0.9:
        doc["call_sites"] = [_value(r) for _ in range(r.randrange(0, 8))]
    if r.random() < 0.8:
        doc["prev_mode_refs"] = [_value(r) for _ in range(r.randrange(0, 6))]
    if r.random() < 0.7:
        doc["guards"] = [_value(r) for _ in range(r.randrange(0, 6))]
    if r.random() < 0.7:
        doc["call_graph"] = {r.choice(_NAMES): r.choice([[r.choice(_NAMES)], "bad", 3]) for _ in range(r.randrange(0, 5))}
    if r.random() < 0.7:
        doc["reachability"] = [_value(r) for _ in range(r.randrange(0, 6))]
    if r.random() < 0.1:
        doc[r.choice(["extra", "junk"])] = _value(r)  # unknown keys are ignored
    return doc


def _limits(r: random.Random) -> Limits:
    if r.random() < 0.5:
        return Limits()
    return Limits(
        max_call_sites=r.choice([1, 3, 1 << 16]),
        max_prev_mode_refs=r.choice([1, 3, 1 << 16]),
        max_guards=r.choice([1, 3, 1 << 16]),
        max_graph_nodes=r.choice([1, 2, 1 << 16]),
        max_edges_per_node=r.choice([1, 2, 1 << 14]),
        max_reachability=r.choice([1, 2, 1 << 18]),
        max_flags_per_site=r.choice([1, 2, 256]),
        max_name_length=r.choice([1, 8, 512]),
        max_warnings=r.choice([1, 4, 64]),
        max_initiators=r.choice([1, 2, 4096]),
        max_receivers=r.choice([1, 2, 4096]),
        max_pairings=r.choice([1, 2, 1 << 14]),
    )


def test_fuzz_parse_driver_only_raises_amm_errors_and_is_bounded():
    r = random.Random(SEED)
    accepted = 0
    _U64 = (1 << 64) - 1
    for _ in range(ITERATIONS):
        limits = _limits(r)
        doc = _doc(r)
        if r.random() < 0.1:
            doc = r.choice([None, 5, "x", [1, 2], ()])  # hostile top-level shapes
        try:
            driver = parse_driver(doc, limits)
        except AmmError:
            continue
        accepted += 1
        assert len(driver.call_sites) <= limits.max_call_sites
        assert len(driver.prev_mode_refs) <= limits.max_prev_mode_refs
        assert len(driver.guards) <= limits.max_guards
        assert len(driver.call_graph) <= limits.max_graph_nodes
        assert len(driver.reachability) <= limits.max_reachability
        assert len(driver.warnings) <= limits.max_warnings + 1
        for site in driver.call_sites:
            assert isinstance(site, CallSite) and len(site.func) <= limits.max_name_length
            assert len(site.flags) <= limits.max_flags_per_site
            assert all(isinstance(f, int) and 0 <= f <= _U64 for f in site.flags)
            assert 0 <= site.mask <= _U64
        for ref in driver.prev_mode_refs:
            assert isinstance(ref, PrevModeRef)
            assert ref.addr is None or 0 <= ref.addr <= _U64
        for guard in driver.guards:
            assert isinstance(guard, Guard) and 0 <= guard.bit_tested <= _U64
        for caller, callees in driver.call_graph.items():
            assert isinstance(caller, str) and len(callees) <= limits.max_edges_per_node
            assert len(set(callees)) == len(callees)
        assert all(isinstance(name, str) for name in driver.functions())
    assert accepted > 200


def _check_result(result: AmmResult, limits: Limits) -> None:
    assert isinstance(result, AmmResult)
    assert len(result.pairings) <= limits.max_pairings
    initiators = set(result.initiators)
    vulnerable = {r.func for r in result.vulnerable_receivers}
    for pairing in result.pairings:
        assert pairing.initiator in initiators
        assert not pairing.receiver.guarded and pairing.receiver.func in vulnerable
        assert pairing.initiator.func in result.reachable
        assert pairing.receiver.func in result.reachable
        assert isinstance(pairing.direct, bool)
        assert pairing.missing_guard == "SL_FORCE_ACCESS_CHECK"
    assert all(isinstance(name, str) for name in result.reachable)


def test_fuzz_analyze_only_raises_amm_errors_and_is_bounded():
    r = random.Random(SEED + 1)
    produced = 0
    for _ in range(ITERATIONS):
        limits = _limits(r)
        doc = _doc(r)
        try:
            result = analyze(doc, limits)
        except AmmError:
            continue
        _check_result(result, limits)
        produced += 1
    assert produced > 200


def test_fuzz_reports_never_raise():
    r = random.Random(SEED + 2)
    rendered = 0
    for _ in range(ITERATIONS):
        try:
            result = analyze(_doc(r), _limits(r))
        except AmmError:
            continue
        title = r.choice(["Driver", "ns::d*v", "", "a\\b", "x" * 50])
        md = markdown_report(result, title)
        text = text_report(result, title)
        assert isinstance(md, str) and md.endswith("\n")
        assert isinstance(text, str) and text.endswith("\n")
        assert isinstance(summary_line(result), str)
        rendered += 1
    assert rendered > 200
