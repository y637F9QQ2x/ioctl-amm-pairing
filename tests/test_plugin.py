"""Tests for the Binary Ninja plugin registration and the Find Pairings command."""

from __future__ import annotations

import binaryninja as bn
import pytest

from ioctl_amm_pairing import plugin
from ioctl_amm_pairing.core.model import IO_FORCE_ACCESS_CHECK


def _instr(op, **kwargs):
    return bn.HighLevelILInstruction(op, **kwargs)


def _open_function(view, name, callee="IoCreateFileEx", flag=IO_FORCE_ACCESS_CHECK):
    func = view.add_function(0x1000 + len(view.functions) * 0x100, name)
    # The Options argument sits at index 13 of IoCreateFile / IoCreateFileEx.
    params = [_instr(bn.HighLevelILOperation.HLIL_CONST, constant=0) for _ in range(13)]
    params.append(_instr(bn.HighLevelILOperation.HLIL_CONST, constant=flag))
    dest = _instr(bn.HighLevelILOperation.HLIL_IMPORT, symbol=bn.CoreSymbol(callee))
    call = _instr(bn.HighLevelILOperation.HLIL_CALL, operands=[dest, list(params)], dest=dest, params=params)
    func.set_hlil(bn.HighLevelILFunction([call]))
    return func


def _dispatch_function(view, name, callee="ExGetPreviousMode"):
    func = view.add_function(0x5000 + len(view.functions) * 0x100, name)
    dest = _instr(bn.HighLevelILOperation.HLIL_IMPORT, symbol=bn.CoreSymbol(callee))
    call = _instr(bn.HighLevelILOperation.HLIL_CALL, operands=[dest], dest=dest, params=[])
    func.set_hlil(bn.HighLevelILFunction([call]))
    return func


@pytest.fixture
def _registered():
    plugin._REGISTERED = False
    plugin.register()
    yield
    plugin._REGISTERED = False


def test_register_is_idempotent(_registered):
    before = list(bn.PluginCommand.registered)
    assert plugin.register() is False
    assert bn.PluginCommand.registered == before


def test_settings_are_registered(_registered):
    settings = bn.Settings()
    assert settings.contains("ioctl_amm_pairing.showReport")
    assert settings.contains("ioctl_amm_pairing.maxPairings")


def test_find_pairings_shows_a_report(_registered):
    view = bn.BinaryView("driver.sys")
    _open_function(view, "Open")
    _dispatch_function(view, "Dispatch")
    task = plugin.find_pairings(view)
    assert task.completed and task.result is not None
    assert len(task.result.pairings) == 1
    assert view.reports and "Candidate pairings" in view.reports[-1][1]


def test_report_is_suppressed_when_the_setting_is_off(_registered):
    bn.Settings().set_bool("ioctl_amm_pairing.showReport", False)
    view = bn.BinaryView("driver.sys")
    _open_function(view, "Open")
    _dispatch_function(view, "Dispatch")
    task = plugin.find_pairings(view)
    assert task.completed and not view.reports
    assert bn.logs("info", "access-mode-mismatch pairing")


def test_headless_logs_the_report(_registered):
    bn.set_ui_enabled(False)
    view = bn.BinaryView("driver.sys")
    _open_function(view, "Open")
    _dispatch_function(view, "Dispatch")
    plugin.find_pairings(view)
    assert bn.logs("info", "Candidate pairings") or bn.logs("info", "==>")


def test_max_pairings_setting_limits_the_table(_registered):
    bn.Settings().set_double("ioctl_amm_pairing.maxPairings", 1)
    view = bn.BinaryView("driver.sys")
    _open_function(view, "Open1")
    _open_function(view, "Open2")
    _dispatch_function(view, "D1")
    _dispatch_function(view, "D2")
    task = plugin.find_pairings(view)
    assert len(task.result.pairings) == 1 and task.result.truncated


def test_limits_falls_back_on_a_bad_setting(_registered):
    bn.Settings().set_double("ioctl_amm_pairing.maxPairings", 0)
    limits = plugin._limits()
    assert limits.max_pairings == 4096


def test_find_pairings_requires_a_view():
    with pytest.raises(ValueError):
        plugin.find_pairings(None)


def test_no_pairings_on_an_empty_view(_registered):
    view = bn.BinaryView("driver.sys")
    task = plugin.find_pairings(view)
    assert task.completed and task.result.empty


def test_task_progress_text_follows_the_stages(_registered, monkeypatch):
    seen = []
    original = plugin._PairingTask._set_progress

    def record(self, text):
        seen.append(text)
        original(self, text)

    monkeypatch.setattr(plugin._PairingTask, "_set_progress", record)
    view = bn.BinaryView("driver.sys")
    _open_function(view, "Open")
    _dispatch_function(view, "Dispatch")
    task = plugin.find_pairings(view)
    assert seen[0].startswith("reading the functions") and seen[-1] == "computing the pairing table"
    assert task.progress == f"{plugin.TITLE}: computing the pairing table"
