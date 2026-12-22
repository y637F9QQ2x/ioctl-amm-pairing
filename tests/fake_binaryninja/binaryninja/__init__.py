"""A small, inspectable stand-in for the parts of the Binary Ninja API this plugin uses.

Names, signatures and enum values follow the real ``binaryninja`` module (see
``tests/test_api_conformance.py``, which checks them against an installed Binary Ninja
when one is found).  The stand-in is written for this project: it reproduces only that
public interface of the Binary Ninja Python API (Vector35/binaryninja-api, MIT license)
and contains no Binary Ninja code or messages.  Everything records what happened
(registered commands, settings, log messages, message boxes, reports) so tests can
assert on it, and :func:`reset` forgets all of it.
"""

from __future__ import annotations

import enum
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

FAKE = True


# ---------------------------------------------------------------------- enums


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class PluginCommandType(enum.IntEnum):
    DefaultPluginCommand = 0
    AddressPluginCommand = 1
    RangePluginCommand = 2
    FunctionPluginCommand = 3


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_IF = 2
    HLIL_WHILE = 3
    HLIL_VAR = 21
    HLIL_STRUCT_FIELD = 22
    HLIL_DEREF = 25
    HLIL_DEREF_FIELD = 26
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_IMPORT = 35
    HLIL_ADD = 36
    HLIL_AND = 40
    HLIL_SX = 63
    HLIL_ZX = 64
    HLIL_LOW_PART = 65
    HLIL_CALL = 66
    HLIL_CMP_E = 67
    HLIL_CMP_NE = 68
    HLIL_TEST_BIT = 77
    HLIL_TAILCALL = 81
    HLIL_VAR_SSA = 121
    HLIL_CALL_SSA = 126


# -------------------------------------------------------------------- logging

log_messages: List[Tuple[str, str, str]] = []
"""``(level, logger name, text)`` for every message logged."""


def _log(level: str, text: Any, logger: str = "") -> None:
    log_messages.append((level, str(logger), str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


def logs(level: Optional[str] = None, contains: str = "") -> List[str]:
    """Texts of the logged messages, filtered by level and substring."""
    return [text for lvl, _, text in log_messages if (level is None or lvl == level) and contains in text]


# ----------------------------------------------------------- UI and threads

_state: Dict[str, Any] = {"ui": True}


def core_ui_enabled() -> bool:
    return bool(_state["ui"])


def set_ui_enabled(value: bool) -> None:
    """Test hook: what ``core_ui_enabled()`` returns."""
    _state["ui"] = bool(value)


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    func()


# --------------------------------------------------------- interaction

message_boxes: List[Dict[str, Any]] = []


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    return MessageBoxButtonResult.OKButton


# ------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records every registration in ``PluginCommand.registered``."""

    registered: List[Dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> List[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def _clear(cls) -> None:
        cls.registered.clear()


# ------------------------------------------------------------------ Settings


class Settings:
    """Dict-backed settings shared by every instance, like the default schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    _TYPES = ("array", "boolean", "number", "string", "object")

    def __init__(self, instance_id: str = "default") -> None:
        self.instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict) or not all(isinstance(parsed.get(f), str) for f in ("title", "type", "description")):
            return False
        if parsed["type"] not in self._TYPES:
            return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, 0.0))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def set_bool(self, key: str, value: bool) -> bool:
        Settings.values[key] = bool(value)
        return True

    def set_double(self, key: str, value: float) -> bool:
        Settings.values[key] = float(value)
        return True

    @classmethod
    def _clear(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ----------------------------------------------------------- background tasks


class BackgroundTaskThread:
    """``start()`` runs ``run()`` synchronously so tests stay deterministic."""

    started: List["BackgroundTaskThread"] = []

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self.progress_texts: List[str] = []
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self.progress_texts[-1] if self.progress_texts else ""

    @progress.setter
    def progress(self, value: str) -> None:
        self.progress_texts.append(str(value))

    def cancel(self) -> None:
        self.cancelled = True

    def finish(self) -> None:
        self.finished = True

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        self.run()

    def join(self, timeout: Any = None) -> None:
        pass


# ------------------------------------------------------------- High Level IL


class FakeHLILInstruction:
    """An HLIL node: an operation, child operands and the scalar fields the plugin reads.

    ``dest``, ``params``, ``constant`` and ``symbol`` are set when relevant; ``text`` is
    what ``str(node)`` returns (the plugin scans it for RequestorMode / PreviousMode).
    Any other named operand of the real API (``left``, ``right``, ``src``, ``offset``,
    ``condition``, ``expr_type``) is passed as a keyword and set as an attribute.
    """

    def __init__(
        self,
        operation: HighLevelILOperation,
        operands: Optional[List[Any]] = None,
        *,
        dest: Any = None,
        params: Optional[List[Any]] = None,
        constant: Any = None,
        symbol: Any = None,
        text: str = "",
        **fields: Any,
    ) -> None:
        self.operation = HighLevelILOperation(operation)
        self._operands = list(operands or [])
        if dest is not None:
            self.dest = dest
        if params is not None:
            self.params = list(params)
        if constant is not None:
            self.constant = constant
        if symbol is not None:
            self.symbol = symbol
        self._text = text
        for name, value in fields.items():
            setattr(self, name, value)

    @property
    def operands(self) -> List[Any]:
        return list(self._operands)

    def __str__(self) -> str:
        return self._text or self.operation.name


class FakeHLILFunction:
    def __init__(self, instructions: Optional[List[Any]] = None) -> None:
        self._instructions = list(instructions or [])

    @property
    def instructions(self) -> List[Any]:
        return list(self._instructions)


# ---------------------------------------------------------------- symbols


class CoreSymbol:
    def __init__(self, name: str, short_name: str = "") -> None:
        self._name = name
        self._short = short_name or name

    @property
    def name(self) -> str:
        return self._name

    @property
    def short_name(self) -> str:
        return self._short


# ---------------------------------------------------------------- functions


class FakeFunction:
    def __init__(self, view: "FakeBinaryView", start: int, name: Optional[str] = None) -> None:
        self.view = view
        self.start = start
        self._name = name or f"sub_{start:x}"
        self._hlil: Optional[FakeHLILFunction] = None

    @property
    def name(self) -> str:
        return self._name

    @property
    def symbol(self) -> CoreSymbol:
        return CoreSymbol(self._name)

    @property
    def hlil(self) -> Optional[FakeHLILFunction]:
        return self._hlil

    def set_hlil(self, hlil: Optional[FakeHLILFunction]) -> None:
        self._hlil = hlil

    def __repr__(self) -> str:
        return f"<func {self._name}@{self.start:#x}>"


# -------------------------------------------------------------- binary views


class FakeBinaryView:
    """A view with functions, symbols and a recorded report list."""

    def __init__(self, filename: str = "driver.sys") -> None:
        self.filename = filename
        self._functions: Dict[int, FakeFunction] = {}
        self._symbols: Dict[int, CoreSymbol] = {}
        self.reports: List[Tuple[str, str, str]] = []

    def add_function(self, start: int, name: Optional[str] = None) -> FakeFunction:
        function = FakeFunction(self, start, name)
        self._functions[start] = function
        return function

    def add_symbol(self, address: int, name: str, short_name: str = "") -> CoreSymbol:
        symbol = CoreSymbol(name, short_name)
        self._symbols[address] = symbol
        return symbol

    @property
    def functions(self) -> List[FakeFunction]:
        return [self._functions[addr] for addr in sorted(self._functions)]

    def get_function_at(self, address: int, plat: Any = None) -> Optional[FakeFunction]:
        return self._functions.get(address)

    def get_symbol_at(self, address: int) -> Optional[CoreSymbol]:
        return self._symbols.get(address)

    def show_markdown_report(self, title: str, markdown: str, plaintext: str = "") -> None:
        self.reports.append((title, markdown, plaintext))


BinaryView = FakeBinaryView
Function = FakeFunction
HighLevelILFunction = FakeHLILFunction
HighLevelILInstruction = FakeHLILInstruction


def reset() -> None:
    """Forget every registration, setting, message box, report and log message."""
    PluginCommand._clear()
    Settings._clear()
    BackgroundTaskThread.started.clear()
    message_boxes.clear()
    log_messages.clear()
    _state.update(ui=True)
