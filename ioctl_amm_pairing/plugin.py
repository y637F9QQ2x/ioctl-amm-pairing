"""Binary Ninja registration: the settings and the Find Pairings command.

The analysis walks every function's High Level IL, so it runs as a cancellable
background task.  :func:`register` is idempotent; the package entry point calls
it once when Binary Ninja loads the plugin.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, Optional, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.crossjoin import AmmResult
from .core.model import Limits
from .core.report import markdown_report, summary_line, text_report

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "TITLE", "find_pairings", "register"]

TITLE = "Access-Mode-Mismatch Pairing"
MENU = "Access-Mode-Mismatch Pairing\\"
SETTINGS_GROUP = "ioctl_amm_pairing"

_IGNORED_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    (
        f"{SETTINGS_GROUP}.showReport",
        {
            "title": "Show Report",
            "type": "boolean",
            "default": True,
            "description": "Show the Markdown pairing report after the command runs. When off, the report is only "
            "written to the log.",
            "ignore": _IGNORED_SCOPES,
        },
    ),
    (
        f"{SETTINGS_GROUP}.maxPairings",
        {
            "title": "Maximum Pairings",
            "type": "number",
            "default": 4096,
            "description": "Upper bound on the number of Initiator by Receiver pairings computed. When reached, the "
            "report shows the counts as lower bounds (at least N).",
            "ignore": _IGNORED_SCOPES,
        },
    ),
)

_REGISTERED = False


def _ui() -> bool:
    return adapter.ui_enabled()


def _setting_bool(key: str, default: bool) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return default
        return bool(settings.get_bool(key))
    except Exception:
        return default


def _setting_number(key: str, default: int) -> int:
    try:
        settings = bn.Settings()
        if not settings.contains(key):
            return default
        value = settings.get_double(key) if hasattr(settings, "get_double") else settings.get_integer(key)
        number = int(value)
        return number if number >= 1 else default
    except Exception:
        return default


def _limits() -> Limits:
    cap = _setting_number(f"{SETTINGS_GROUP}.maxPairings", 4096)
    try:
        return Limits(max_pairings=cap)
    except ValueError:
        return Limits()


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            adapter.show_message(TITLE, f"{action.__name__} failed: {exc}", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


class _PairingTask(bn.BackgroundTaskThread):
    """Collect the driver facts and compute the pairing table in the background."""

    def __init__(self, bv: Any) -> None:
        super().__init__(f"{TITLE}: analyzing", True)
        self.bv = bv
        self.result: Optional[AmmResult] = None
        self.completed = False

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def _set_progress(self, text: str) -> None:
        self.progress = f"{TITLE}: {text}"

    def run(self) -> None:
        try:
            self.progress = f"{TITLE}: reading the functions"
            result = adapter.analyze_view(
                self.bv, _limits(), should_cancel=self._cancelled, progress=self._set_progress
            )
            if self._cancelled():
                adapter.log("warn", "cancelled")
                return
            self.result = result
            self._report(result)
            self.completed = True
        except Exception:
            adapter.log("error", f"the analysis failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The analysis failed; the details are in the log.", error=True)
        finally:
            self.finish()

    def _report(self, result: AmmResult) -> None:
        for warning in result.warnings:
            adapter.log("warn", warning)
        adapter.log("info", summary_line(result))
        if _setting_bool(f"{SETTINGS_GROUP}.showReport", True):
            adapter.show_report(self.bv, TITLE, markdown_report(result, TITLE), text_report(result, TITLE))


def find_pairings(bv: Any) -> Optional["_PairingTask"]:
    """Command: compute the Access-Mode-Mismatch pairing table for this driver."""
    if bv is None:
        raise ValueError("Find Access-Mode-Mismatch Pairings needs a view")
    task = _PairingTask(bv)
    task.start()
    return task


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    (
        "register",
        MENU + "Find Access-Mode-Mismatch Pairings",
        "Pair forced-access-check file opens with dispatch handlers that trust the requestor mode without "
        "co-testing SL_FORCE_ACCESS_CHECK",
        find_pairings,
        _valid_view,
    ),
)

_REGISTRARS = {"register": "register"}


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register the setting {key}")


def register() -> bool:
    """Register the settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, is_valid in COMMANDS:
        getattr(bn.PluginCommand, _REGISTRARS[method])(name, description, _safe(action), is_valid)
    return True
