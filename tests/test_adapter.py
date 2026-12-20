"""Tests for the Binary Ninja adapter (fact collection and report plumbing)."""

from __future__ import annotations

import binaryninja as bn

from ioctl_amm_pairing import bn_adapter as adapter
from ioctl_amm_pairing.core.model import IO_FORCE_ACCESS_CHECK


def _instr(op, **kwargs):
    return bn.HighLevelILInstruction(op, **kwargs)


_OP = bn.HighLevelILOperation


def _call(callee=None, *, params=None, address=None, extra=None):
    operands = []
    kwargs = {}
    if callee is not None:
        dest = _instr(_OP.HLIL_IMPORT, symbol=bn.CoreSymbol(callee))
    else:
        dest = _instr(_OP.HLIL_CONST_PTR, constant=address)
    operands.append(dest)
    kwargs["dest"] = dest
    params = params or []
    kwargs["params"] = params
    operands.append(list(params))
    if extra:
        operands.extend(extra)
    return _instr(_OP.HLIL_CALL, operands=operands, **kwargs)


def test_collect_finds_initiator_call_sites_with_flags():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Open")
    const = _instr(_OP.HLIL_CONST, constant=IO_FORCE_ACCESS_CHECK)
    func.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=[const])]))
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [{"func": "Open", "callee": "IoCreateFileEx", "flag_args": [IO_FORCE_ACCESS_CHECK]}]
    assert data["call_graph"]["Open"] == ["IoCreateFileEx"]


def test_collect_resolves_callee_through_get_function_at():
    view = bn.BinaryView("driver.sys")
    view.add_function(0x2000, "IoCreateFile")
    func = view.add_function(0x1000, "Open")
    func.set_hlil(bn.HighLevelILFunction([_call(address=0x2000)]))
    data = adapter.collect_driver_data(view)
    assert any(site["callee"] == "IoCreateFile" for site in data["call_sites"])


def test_collect_resolves_callee_through_get_symbol_at():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    view.add_symbol(0x3000, "ExGetPreviousMode")
    func.set_hlil(bn.HighLevelILFunction([_call(address=0x3000)]))
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"] == [{"func": "Dispatch", "addr": 0x1000}]


def test_collect_detects_prev_mode_field_read():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    field = _instr(_OP.HLIL_DEREF_FIELD, text="Irp->RequestorMode")
    func.set_hlil(bn.HighLevelILFunction([field]))
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"][0]["func"] == "Dispatch"


def test_collect_detects_guard_bit_tests():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    const = _instr(_OP.HLIL_CONST, constant=1)
    guard = _instr(_OP.HLIL_AND, operands=[const])
    deref = _instr(_OP.HLIL_DEREF_FIELD, text="stack->RequestorMode")
    func.set_hlil(bn.HighLevelILFunction([deref, guard]))
    data = adapter.collect_driver_data(view)
    assert {"func": "Dispatch", "bit_tested": 1} in data["guards"]


def test_collect_skips_functions_without_hlil():
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "NoIL")
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [] and data["prev_mode_refs"] == []


def test_collect_honours_should_cancel():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Open")
    const = _instr(_OP.HLIL_CONST, constant=IO_FORCE_ACCESS_CHECK)
    func.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=[const])]))
    data = adapter.collect_driver_data(view, should_cancel=lambda: True)
    assert data["call_sites"] == []


def test_analyze_view_end_to_end():
    view = bn.BinaryView("driver.sys")
    opener = view.add_function(0x1000, "Open")
    const = _instr(_OP.HLIL_CONST, constant=IO_FORCE_ACCESS_CHECK)
    opener.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=[const])]))
    dispatch = view.add_function(0x5000, "Dispatch")
    dispatch.set_hlil(bn.HighLevelILFunction([_call("ExGetPreviousMode")]))
    result = adapter.analyze_view(view)
    assert len(result.pairings) == 1


def test_show_report_uses_the_ui_when_enabled():
    view = bn.BinaryView("driver.sys")
    adapter.show_report(view, "Title", "# markdown", "plain")
    assert view.reports == [("Title", "# markdown", "plain")]


def test_show_report_logs_when_headless():
    bn.set_ui_enabled(False)
    view = bn.BinaryView("driver.sys")
    adapter.show_report(view, "Title", "# markdown", "plain text here")
    assert not view.reports and bn.logs("info", "plain text here")


def test_show_message_only_in_ui():
    bn.set_ui_enabled(False)
    adapter.show_message("T", "hi")
    assert bn.message_boxes == []
    bn.set_ui_enabled(True)
    adapter.show_message("T", "oops", error=True)
    assert bn.message_boxes and bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon


def test_log_levels():
    adapter.log("warn", "careful")
    adapter.log("unknown-level", "still logged")
    assert bn.logs("warn", "careful")
    assert bn.logs("info", "still logged")


def test_ui_enabled_reflects_core_state():
    assert adapter.ui_enabled() is True
    bn.set_ui_enabled(False)
    assert adapter.ui_enabled() is False
