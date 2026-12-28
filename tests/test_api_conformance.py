"""Check the fake Binary Ninja API against known values and, when present, an installed one.

The fake under ``tests/fake_binaryninja`` reproduces only the public interface the
plugin uses.  These tests pin the enum values the plugin depends on to the values the
real Binary Ninja API publishes, and, when an installed API is pointed at with
``IOCTL_AMM_PAIRING_BN_API``, compare the names the plugin uses against it.  The
installed-API test skips when no path is given (so it always skips on CI).
"""

from __future__ import annotations

import importlib
import os
import sys

import pytest

import binaryninja as fake

#: HighLevelILOperation members the plugin reads, with the values the real API publishes.
_EXPECTED_HLIL = {
    "HLIL_CALL": 66,
    "HLIL_TAILCALL": 81,
    "HLIL_CALL_SSA": 126,
    "HLIL_AND": 40,
    "HLIL_TEST_BIT": 77,
    "HLIL_CONST": 30,
    "HLIL_CONST_PTR": 32,
    "HLIL_STRUCT_FIELD": 22,
    "HLIL_DEREF_FIELD": 26,
    "HLIL_VAR": 21,
    "HLIL_VAR_SSA": 121,
    "HLIL_IF": 2,
    "HLIL_WHILE": 3,
    "HLIL_DEREF": 25,
    "HLIL_ADD": 36,
    "HLIL_SX": 63,
    "HLIL_ZX": 64,
    "HLIL_LOW_PART": 65,
    "HLIL_ASSIGN": 17,
    "HLIL_ASSIGN_MEM_SSA": 117,
}
_EXPECTED_MESSAGE_ICON = {"InformationIcon": 0, "QuestionIcon": 1, "WarningIcon": 2, "ErrorIcon": 3}


def test_fake_is_the_fake():
    assert getattr(fake, "FAKE", False)


def test_fake_hlil_operation_values_match_the_published_api():
    for name, value in _EXPECTED_HLIL.items():
        member = getattr(fake.HighLevelILOperation, name)
        assert int(member) == value, name


def test_fake_message_box_icon_values_match_the_published_api():
    for name, value in _EXPECTED_MESSAGE_ICON.items():
        assert int(getattr(fake.MessageBoxIcon, name)) == value, name


def test_fake_exposes_the_names_the_plugin_uses():
    for name in (
        "log_info", "log_warn", "log_error", "log_debug", "core_ui_enabled", "show_message_box",
        "PluginCommand", "Settings", "BackgroundTaskThread", "MessageBoxButtonSet", "MessageBoxIcon",
        "HighLevelILOperation",
    ):
        assert hasattr(fake, name), name
    for method in ("register", "register_for_address", "register_for_function"):
        assert callable(getattr(fake.PluginCommand, method)), method
    for method in ("register_group", "register_setting", "contains", "get_bool"):
        assert callable(getattr(fake.Settings, method)), method


def _installed_api():
    path = os.environ.get("IOCTL_AMM_PAIRING_BN_API")
    if not path or not os.path.isdir(path):
        return None
    saved = list(sys.path)
    saved_modules = {name: sys.modules.pop(name) for name in list(sys.modules) if name.split(".")[0] == "binaryninja"}
    try:
        sys.path.insert(0, path)
        return importlib.import_module("binaryninja")
    except Exception:
        return None
    finally:
        sys.path[:] = saved
        for name in [n for n in sys.modules if n.split(".")[0] == "binaryninja"]:
            del sys.modules[name]
        sys.modules.update(saved_modules)


def test_against_installed_binary_ninja():
    real = _installed_api()
    if real is None or getattr(real, "FAKE", False):
        pytest.skip("no installed Binary Ninja API (set IOCTL_AMM_PAIRING_BN_API to its python dir)")
    for name, value in _EXPECTED_HLIL.items():
        assert int(getattr(real.HighLevelILOperation, name)) == value, name
    for name in ("log_info", "core_ui_enabled", "show_message_box", "PluginCommand", "Settings"):
        assert hasattr(real, name), name
