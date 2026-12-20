"""Bridge between Binary Ninja objects and the pure core.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.
Everything here only *collects* structured facts from the view's High Level IL
(calls to the NT file-open routines with their constant flag arguments, calls
that read the previous mode, bit tests of the create-IRP flags, and the call
graph) and hands them to the core as the plain mapping
:func:`~.core.model.parse_driver` accepts.  The core makes every decision.

The collection is best effort and bounded: it is the plugin's own convenience
path, while the orchestrator tool runs the core on analysis data a caller
supplies directly.  Every read of a Binary Ninja object is guarded, so an
object that does not behave as expected is skipped rather than allowed to break
the command.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

import binaryninja as bn

from .core.crossjoin import AmmResult, analyze
from .core.model import INITIATOR_CALLEES, Limits

__all__ = [
    "LOGGER_NAME",
    "analyze_view",
    "collect_driver_data",
    "log",
    "show_message",
    "show_report",
    "ui_enabled",
]

LOGGER_NAME = "Access-Mode-Mismatch Pairing"

#: Names that, when called, read the requestor's previous mode.
_PREV_MODE_CALLEES = frozenset(
    {"ExGetPreviousMode", "ExGetPreviousModeByThread", "KeGetPreviousMode", "PsGetCurrentThreadPreviousMode"}
)
#: Substrings in a token's text that mark a read of the IRP requestor mode.
_PREV_MODE_NAMES = ("RequestorMode", "PreviousMode")

_MAX_FUNCTIONS = 1 << 16
_MAX_INSTRUCTIONS_PER_FUNCTION = 1 << 16
_MAX_NODES_PER_INSTRUCTION = 4096
_MAX_DEPTH = 64


def log(level: str, message: str) -> None:
    writer = {
        "debug": bn.log_debug,
        "info": bn.log_info,
        "warn": bn.log_warn,
        "error": bn.log_error,
    }.get(level, bn.log_info)
    try:
        writer(message, LOGGER_NAME)
    except Exception:
        pass


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if not ui_enabled():
        return
    try:
        icon = (
            bn.MessageBoxIcon.ErrorIcon
            if error
            else bn.MessageBoxIcon.WarningIcon
            if warning
            else bn.MessageBoxIcon.InformationIcon
        )
        bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
    except Exception:
        pass


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show a Markdown report in the UI, or log the plain-text form when headless."""
    if ui_enabled():
        try:
            bv.show_markdown_report(title, markdown, plaintext)
            return
        except Exception as exc:
            log("warn", f"could not show the report ({exc}); logging it instead")
    log("info", plaintext)


def _safe(func: Callable[[], Any], default: Any = None) -> Any:
    try:
        return func()
    except Exception:
        return default


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= (1 << 64) - 1 else None


def _op_name(node: Any) -> str:
    op = _safe(lambda: node.operation)
    name = getattr(op, "name", None)
    return name if isinstance(name, str) else ""


def _func_name(func: Any) -> str:
    for read in (lambda: func.symbol.short_name, lambda: func.name):
        name = _safe(read)
        if isinstance(name, str) and name:
            return name
    start = _safe(lambda: func.start)
    return f"sub_{start:x}" if isinstance(start, int) and start >= 0 else "function"


def _callee_name(bv: Any, dest: Any) -> str:
    """Resolve the name of an HLIL call destination, best effort."""
    name = _safe(lambda: dest.symbol.short_name) or _safe(lambda: dest.symbol.name)
    if isinstance(name, str) and name:
        return name
    address = _int(_safe(lambda: dest.constant))
    if address is None:
        return ""
    target = _safe(lambda: bv.get_function_at(address))
    if target is not None:
        return _func_name(target)
    symbol = _safe(lambda: bv.get_symbol_at(address))
    name = _safe(lambda: symbol.short_name) or _safe(lambda: symbol.name) if symbol is not None else None
    return name if isinstance(name, str) else ""


def _children(node: Any) -> List[Any]:
    operands = _safe(lambda: list(node.operands), None)
    if operands is None:
        return []
    return operands[:_MAX_NODES_PER_INSTRUCTION]


class _FunctionFacts:
    """Facts gathered from one function's High Level IL."""

    def __init__(self) -> None:
        self.call_sites: List[Dict[str, Any]] = []
        self.callees: List[str] = []
        self.prev_mode: bool = False
        self.guard_bits: List[int] = []


def _visit(bv: Any, node: Any, facts: _FunctionFacts, depth: int, budget: List[int]) -> None:
    if node is None or depth > _MAX_DEPTH or budget[0] <= 0:
        return
    budget[0] -= 1
    op = _op_name(node)
    if op in ("HLIL_CALL", "HLIL_TAILCALL", "HLIL_CALL_SSA"):
        dest = _safe(lambda: node.dest)
        callee = _callee_name(bv, dest) if dest is not None else ""
        if callee:
            if callee not in facts.callees:
                facts.callees.append(callee)
            if callee in _PREV_MODE_CALLEES:
                facts.prev_mode = True
            if callee in INITIATOR_CALLEES:
                flags = _call_flags(node)
                facts.call_sites.append({"func": "", "callee": callee, "flag_args": flags})
    elif op in ("HLIL_AND", "HLIL_TEST_BIT"):
        for bit in _constant_children(node):
            facts.guard_bits.append(bit)
    if op in ("HLIL_STRUCT_FIELD", "HLIL_DEREF_FIELD", "HLIL_VAR", "HLIL_VAR_SSA"):
        text = _safe(lambda: str(node))
        if isinstance(text, str) and any(name in text for name in _PREV_MODE_NAMES):
            facts.prev_mode = True
    for child in _children(node):
        if _op_name(child):
            _visit(bv, child, facts, depth + 1, budget)
        elif isinstance(child, (list, tuple)):
            for item in child[:_MAX_NODES_PER_INSTRUCTION]:
                if _op_name(item):
                    _visit(bv, item, facts, depth + 1, budget)


def _call_flags(node: Any) -> List[int]:
    params = _safe(lambda: list(node.params), []) or []
    flags: List[int] = []
    for param in params[:_MAX_NODES_PER_INSTRUCTION]:
        value = _int(_safe(lambda p=param: p.constant))
        if value is not None:
            flags.append(value)
    return flags


def _constant_children(node: Any) -> List[int]:
    found: List[int] = []
    for child in _children(node):
        if _op_name(child) in ("HLIL_CONST", "HLIL_CONST_PTR"):
            value = _int(_safe(lambda c=child: c.constant))
            if value is not None:
                found.append(value)
    return found


def _instructions(func: Any) -> List[Any]:
    hlil = _safe(lambda: func.hlil)
    if hlil is None:
        return []
    instructions = _safe(lambda: list(hlil.instructions), None)
    if instructions is None:
        return []
    return instructions[:_MAX_INSTRUCTIONS_PER_FUNCTION]


def collect_driver_data(bv: Any, should_cancel: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Collect the driver analysis facts from ``bv`` as the mapping the core accepts.

    Reachability is left to the caller (the orchestrator path), so the mapping
    carries no ``reachability`` key; with none, the core treats every function
    as reachable and the pairing cap bounds the table.
    """
    call_sites: List[Dict[str, Any]] = []
    prev_mode_refs: List[Dict[str, Any]] = []
    guards: List[Dict[str, Any]] = []
    call_graph: Dict[str, List[str]] = {}
    functions = _safe(lambda: list(bv.functions), []) or []
    for func in functions[:_MAX_FUNCTIONS]:
        if should_cancel is not None and _safe(should_cancel, False):
            break
        name = _func_name(func)
        facts = _FunctionFacts()
        budget = [_MAX_NODES_PER_INSTRUCTION * 64]
        for instr in _instructions(func):
            _visit(bv, instr, facts, 0, budget)
        for site in facts.call_sites:
            site["func"] = name
            call_sites.append(site)
        if facts.prev_mode:
            prev_mode_refs.append({"func": name, "addr": _int(_safe(lambda: func.start))})
        for bit in facts.guard_bits:
            guards.append({"func": name, "bit_tested": bit})
        if facts.callees:
            call_graph[name] = facts.callees
    return {
        "call_sites": call_sites,
        "prev_mode_refs": prev_mode_refs,
        "guards": guards,
        "call_graph": call_graph,
    }


def analyze_view(bv: Any, limits: Optional[Limits] = None,
                 should_cancel: Optional[Callable[[], bool]] = None) -> AmmResult:
    """Collect the facts from ``bv`` and compute the AMM pairing table."""
    data = collect_driver_data(bv, should_cancel=should_cancel)
    return analyze(data, limits, should_cancel=should_cancel)
