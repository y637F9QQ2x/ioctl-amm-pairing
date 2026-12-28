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


def _const(value):
    return _instr(_OP.HLIL_CONST, constant=value)


def _open_params(options, *, share=1, disposition=1, access=0x120089):
    """A realistic IoCreateFile/IoCreateFileEx argument list with ``options`` at index 13.

    The other arguments have bit 0 set the way real calls do (FILE_GENERIC_READ,
    FILE_SHARE_READ, FILE_OPEN) and pointers are HLIL_CONST_PTR, so only a
    positional read of ``Options`` gives the right answer.
    """
    return [
        _instr(_OP.HLIL_VAR, text="FileHandle"),
        _const(access),
        _instr(_OP.HLIL_CONST_PTR, constant=0x7FF0),
        _instr(_OP.HLIL_CONST_PTR, constant=0x7FF8),
        _instr(_OP.HLIL_CONST_PTR, constant=0),
        _const(0x80),
        _const(share),
        _const(disposition),
        _const(0x400 | 0x20),
        _instr(_OP.HLIL_CONST_PTR, constant=0),
        _const(0),
        _const(0),
        _instr(_OP.HLIL_CONST_PTR, constant=0),
        options if not isinstance(options, int) else _const(options),
        _instr(_OP.HLIL_CONST_PTR, constant=0),
    ]


def _flags_read(offset=2, *, typed=True):
    """``IrpSp->Flags`` (offset 2) or ``IrpSp->Control`` (offset 3) as real HLIL shapes it."""
    if typed:
        src = _instr(_OP.HLIL_VAR, text="IrpSp", expr_type="struct _IO_STACK_LOCATION*")
        return _instr(_OP.HLIL_DEREF_FIELD, src=src, offset=offset, text=f"IrpSp->field_{offset}")
    base = _instr(_OP.HLIL_VAR, text="CurrentStackLocation_1")
    address = _instr(_OP.HLIL_ADD, left=base, right=_const(offset), text=f"CurrentStackLocation_1 + {offset}")
    return _instr(_OP.HLIL_DEREF, src=address, text=f"*(CurrentStackLocation_1 + {offset})")


def _and(value, mask):
    mask_node = _const(mask)
    return _instr(_OP.HLIL_AND, operands=[value, mask_node], left=value, right=mask_node)


def _test_bit(value, bit):
    bit_node = _const(bit)
    return _instr(_OP.HLIL_TEST_BIT, operands=[value, bit_node], left=value, right=bit_node)


def test_collect_finds_initiator_call_sites_with_flags():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Open")
    func.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=_open_params(IO_FORCE_ACCESS_CHECK))]))
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [{"func": "Open", "callee": "IoCreateFileEx", "options": IO_FORCE_ACCESS_CHECK}]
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


def test_store_to_requestor_mode_is_not_a_prev_mode_read():
    """``Irp->RequestorMode = 0`` in a function that builds its own IRP is a write, not a read."""
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "BuildIrp")
    irp = _instr(_OP.HLIL_VAR, text="Irp")
    dest = _instr(_OP.HLIL_DEREF_FIELD, operands=[irp], src=irp, offset=0x40, text="Irp->RequestorMode")
    zero = _const(0)
    store = _instr(_OP.HLIL_ASSIGN, operands=[dest, zero], dest=dest, src=zero, text="Irp->RequestorMode = 0")
    func.set_hlil(bn.HighLevelILFunction([store]))
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"] == []


def test_store_whose_source_reads_requestor_mode_is_a_read():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    mode = _instr(_OP.HLIL_VAR, text="mode")
    read = _instr(_OP.HLIL_DEREF_FIELD, text="Irp->RequestorMode")
    store = _instr(_OP.HLIL_ASSIGN, operands=[mode, read], dest=mode, src=read, text="mode = Irp->RequestorMode")
    func.set_hlil(bn.HighLevelILFunction([store]))
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"] == [{"func": "Dispatch", "addr": 0x1000}]


def test_call_inside_a_store_destination_address_is_still_collected():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    call = _call("ExGetPreviousMode")
    dest = _instr(_OP.HLIL_DEREF, operands=[call], src=call, text="*ExGetPreviousMode()")
    zero = _const(0)
    store = _instr(_OP.HLIL_ASSIGN, operands=[dest, zero], dest=dest, src=zero)
    func.set_hlil(bn.HighLevelILFunction([store]))
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"] == [{"func": "Dispatch", "addr": 0x1000}]


def test_collect_detects_guard_bit_tests():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Dispatch")
    guard = _and(_flags_read(), 1)
    deref = _instr(_OP.HLIL_DEREF_FIELD, text="stack->RequestorMode")
    func.set_hlil(bn.HighLevelILFunction([deref, guard]))
    data = adapter.collect_driver_data(view)
    assert {"func": "Dispatch", "bit_tested": 1, "encoding": "mask", "field": "Flags"} in data["guards"]


def test_collect_skips_functions_without_hlil():
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "NoIL")
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [] and data["prev_mode_refs"] == []


def test_collect_honours_should_cancel():
    view = bn.BinaryView("driver.sys")
    func = view.add_function(0x1000, "Open")
    func.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=_open_params(IO_FORCE_ACCESS_CHECK))]))
    data = adapter.collect_driver_data(view, should_cancel=lambda: True)
    assert data["call_sites"] == []


def test_analyze_view_end_to_end():
    view = bn.BinaryView("driver.sys")
    opener = view.add_function(0x1000, "Open")
    opener.set_hlil(bn.HighLevelILFunction([_call("IoCreateFileEx", params=_open_params(IO_FORCE_ACCESS_CHECK))]))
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


# --- Regressions: Options read by position ---


def _dispatch(view, start=0x5000, name="Dispatch", extra=()):
    func = view.add_function(start, name)
    func.set_hlil(bn.HighLevelILFunction([_call("ExGetPreviousMode"), *extra]))
    return func


def test_realistic_open_with_options_zero_is_not_an_initiator():
    # DesiredAccess FILE_GENERIC_READ, ShareAccess 1, Disposition 1: bit 0 set
    # everywhere except Options, which is what decides.
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "Open").set_hlil(
        bn.HighLevelILFunction([_call("IoCreateFileEx", params=_open_params(0))])
    )
    _dispatch(view)
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [{"func": "Open", "callee": "IoCreateFileEx", "options": 0}]
    result = adapter.analyze_view(view)
    assert result.initiators == () and result.pairings == ()


def test_real_clfs_shape_options_0x101_is_an_initiator():
    # IoCreateFileSpecifyDeviceObjectHint(..., 0xc0000000, ..., 0x80, 1, 1, 0x800e, ..., 0x101, nullptr)
    view = bn.BinaryView("clfs.sys")
    view.add_function(0x1000, "Remove").set_hlil(
        bn.HighLevelILFunction(
            [_call("IoCreateFileSpecifyDeviceObjectHint", params=_open_params(0x101, access=0xC0000000))]
        )
    )
    _dispatch(view)
    result = adapter.analyze_view(view)
    assert [i.func for i in result.initiators] == ["Remove"] and len(result.pairings) == 1


def test_non_constant_or_pointer_options_are_not_read():
    for options in (_instr(_OP.HLIL_VAR, text="Options"), _instr(_OP.HLIL_CONST_PTR, constant=1)):
        view = bn.BinaryView("driver.sys")
        view.add_function(0x1000, "Open").set_hlil(
            bn.HighLevelILFunction([_call("IoCreateFile", params=_open_params(options))])
        )
        data = adapter.collect_driver_data(view)
        assert data["call_sites"] == [{"func": "Open", "callee": "IoCreateFile"}]


def test_short_argument_list_has_no_options():
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "Open").set_hlil(
        bn.HighLevelILFunction([_call("IoCreateFileEx", params=[_const(IO_FORCE_ACCESS_CHECK)])])
    )
    assert adapter.collect_driver_data(view)["call_sites"] == [{"func": "Open", "callee": "IoCreateFileEx"}]


def test_zwcreatefile_with_odd_arguments_is_never_an_initiator():
    # ZwCreateFile(&h, 0x80, &oa, &iosb, nullptr, 0x80, 7, 1, 1, nullptr, 0) as clfs.sys calls it.
    params = [_instr(_OP.HLIL_VAR, text="h"), _const(0x80), _instr(_OP.HLIL_CONST_PTR, constant=8),
              _instr(_OP.HLIL_CONST_PTR, constant=16), _instr(_OP.HLIL_CONST_PTR, constant=0), _const(0x80),
              _const(7), _const(1), _const(1), _instr(_OP.HLIL_CONST_PTR, constant=0), _const(0)]
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "Query").set_hlil(bn.HighLevelILFunction([_call("ZwCreateFile", params=params)]))
    _dispatch(view)
    data = adapter.collect_driver_data(view)
    assert data["call_sites"] == [{"func": "Query", "callee": "ZwCreateFile"}]
    assert adapter.analyze_view(view).initiators == ()


# --- Regressions: guards tied to IO_STACK_LOCATION.Flags ---


def _receiver_guarded(*statements):
    view = bn.BinaryView("driver.sys")
    _dispatch(view, extra=statements)
    (receiver,) = adapter.analyze_view(view).receivers
    return receiver.guarded


def test_and_on_an_unrelated_value_is_not_a_guard():
    value = _instr(_OP.HLIL_VAR, text="rax_1")
    view = bn.BinaryView("driver.sys")
    _dispatch(view, extra=[_and(value, 0xFF), _and(value, 0xFFFFFFFF), _and(value, 1)])
    assert adapter.collect_driver_data(view)["guards"] == []
    assert not _receiver_guarded(_and(value, 0xFF), _and(value, 1))


def test_irp_flags_field_is_not_the_stack_location_flags():
    irp = _instr(_OP.HLIL_VAR, text="Irp", expr_type="struct _IRP*")
    field = _instr(_OP.HLIL_DEREF_FIELD, src=irp, offset=0x10, text="Irp->Flags")
    assert not _receiver_guarded(_and(field, 1))
    other = _instr(_OP.HLIL_DEREF_FIELD, src=irp, offset=2, text="Irp->Size")
    assert not _receiver_guarded(_and(other, 1))


def test_typed_stack_flags_force_test_guards():
    assert _receiver_guarded(_and(_flags_read(2), 1))


def test_raw_offset_stack_flags_force_test_guards():
    assert _receiver_guarded(_and(_flags_read(2, typed=False), 1))


def test_untyped_irp_offset_stack_location_is_recognized():
    irp = _instr(_OP.HLIL_VAR, text="arg2")
    slot = _instr(_OP.HLIL_ADD, left=irp, right=_const(0xB8), text="arg2 + 0xb8")
    stack = _instr(_OP.HLIL_DEREF, src=slot, text="*(arg2 + 0xb8)")
    address = _instr(_OP.HLIL_ADD, left=stack, right=_const(2), text="*(arg2 + 0xb8) + 2")
    flags = _instr(_OP.HLIL_DEREF, src=address, text="*(*(arg2 + 0xb8) + 2)")
    zx = _instr(_OP.HLIL_ZX, src=flags, text="zx.d(*(*(arg2 + 0xb8) + 2))")
    assert _receiver_guarded(_and(zx, 1))


def test_struct_field_form_and_constant_on_the_left():
    src = _instr(_OP.HLIL_VAR, text="stack", expr_type="struct _IO_STACK_LOCATION")
    field = _instr(_OP.HLIL_STRUCT_FIELD, src=src, offset=2, text="stack.Flags")
    mask = _const(1)
    node = _instr(_OP.HLIL_AND, operands=[mask, field], left=mask, right=field)
    assert _receiver_guarded(node)


def test_control_byte_test_does_not_guard():
    view = bn.BinaryView("driver.sys")
    _dispatch(view, extra=[_and(_flags_read(3, typed=False), 1)])
    assert adapter.collect_driver_data(view)["guards"] == [
        {"func": "Dispatch", "bit_tested": 1, "encoding": "mask", "field": "Control"}
    ]
    assert not adapter.analyze_view(view).receivers[0].guarded


def test_width_mask_on_the_flags_byte_does_not_guard():
    assert not _receiver_guarded(_and(_flags_read(2), 0xFF))


def test_test_bit_constant_is_a_bit_position():
    view = bn.BinaryView("driver.sys")
    _dispatch(view, extra=[_test_bit(_flags_read(2), 0)])
    assert adapter.collect_driver_data(view)["guards"] == [
        {"func": "Dispatch", "bit_tested": 0, "encoding": "bit_index", "field": "Flags"}
    ]
    assert _receiver_guarded(_test_bit(_flags_read(2), 0))
    # bt flags, 1 tests mask 0x2 (SL_OPEN_PAGING_FILE), not SL_FORCE_ACCESS_CHECK.
    assert not _receiver_guarded(_test_bit(_flags_read(2), 1))


def test_test_bit_on_an_unrelated_value_is_not_a_guard():
    assert not _receiver_guarded(_test_bit(_instr(_OP.HLIL_VAR, text="result"), 0))


# --- Regressions: caps and unreadable HLIL are reported ---


def test_unreadable_hlil_is_warned_and_truncated():
    view = bn.BinaryView("driver.sys")
    view.add_function(0x1000, "NoIL")
    _dispatch(view)
    data = adapter.collect_driver_data(view)
    assert data["truncated"] and any("at least 1 functions had no readable" in w for w in data["warnings"])
    assert bn.logs("warn", "no readable High Level IL")
    result = adapter.analyze_view(view)
    assert result.truncated and any("no readable" in w for w in result.warnings)


def test_clean_collection_is_not_truncated():
    view = bn.BinaryView("driver.sys")
    _dispatch(view)
    data = adapter.collect_driver_data(view)
    assert data["warnings"] == [] and data["truncated"] is False
    assert not adapter.analyze_view(view).truncated


def test_function_cap_is_reported(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_FUNCTIONS", 1)
    view = bn.BinaryView("driver.sys")
    _dispatch(view, 0x1000, "A")
    _dispatch(view, 0x2000, "B")
    data = adapter.collect_driver_data(view)
    assert data["prev_mode_refs"] == [{"func": "A", "addr": 0x1000}]
    assert any("at least 1 functions past the cap of 1" in w for w in data["warnings"])


def test_instruction_cap_is_reported(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_INSTRUCTIONS_PER_FUNCTION", 1)
    view = bn.BinaryView("driver.sys")
    _dispatch(view, extra=[_and(_flags_read(2), 1)])
    data = adapter.collect_driver_data(view)
    assert data["guards"] == [] and data["truncated"]
    assert any("more than 1 instructions" in w for w in data["warnings"])


def test_node_budget_depth_and_operand_caps_are_reported(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_NODES_PER_INSTRUCTION", 1)
    view = bn.BinaryView("driver.sys")
    # The per-function node budget is _MAX_NODES_PER_INSTRUCTION * 64 = 64 nodes here.
    _dispatch(view, extra=[_and(_flags_read(2), 1) for _ in range(70)])
    data = adapter.collect_driver_data(view)
    assert data["truncated"]
    assert any("operands" in w for w in data["warnings"])
    assert any("at least 1 functions ran out of the per-function node budget" in w for w in data["warnings"])
    monkeypatch.setattr(adapter, "_MAX_NODES_PER_INSTRUCTION", 4096)
    monkeypatch.setattr(adapter, "_MAX_DEPTH", 0)
    data = adapter.collect_driver_data(view)
    assert any("nested deeper than 0" in w for w in data["warnings"])


def test_statement_bodies_are_not_walked_twice():
    # hlil.instructions yields the call inside the if body as its own statement,
    # so the body of the HLIL_IF must not be walked again.
    view = bn.BinaryView("driver.sys")
    call = _call("IoCreateFileEx", params=_open_params(IO_FORCE_ACCESS_CHECK))
    body = _instr(_OP.HLIL_BLOCK, operands=[[call]])
    condition = _and(_flags_read(2), 1)
    branch = _instr(_OP.HLIL_IF, operands=[condition, body, None], condition=condition)
    view.add_function(0x1000, "Open").set_hlil(bn.HighLevelILFunction([branch, call]))
    data = adapter.collect_driver_data(view)
    assert len(data["call_sites"]) == 1
    assert len(data["guards"]) == 1


# --- Regressions: progress reporting ---


def test_collect_reports_progress():
    view = bn.BinaryView("driver.sys")
    for k in range(3):
        _dispatch(view, 0x1000 * (k + 1), f"D{k}")
    calls = []
    adapter.collect_driver_data(view, progress=lambda done, total: calls.append((done, total)))
    assert calls[0] == (0, 3) and calls[-1] == (3, 3)


def test_analyze_view_reports_each_stage():
    view = bn.BinaryView("driver.sys")
    _dispatch(view)
    texts = []
    adapter.analyze_view(view, progress=texts.append)
    assert texts[0] == "reading the functions (0/1)"
    assert "reading the functions (1/1)" in texts and texts[-1] == "computing the pairing table"


def test_a_failing_progress_callback_does_not_break_collection():
    view = bn.BinaryView("driver.sys")
    _dispatch(view)

    def boom(*_args):
        raise RuntimeError("ui gone")

    assert adapter.collect_driver_data(view, progress=boom)["prev_mode_refs"]
