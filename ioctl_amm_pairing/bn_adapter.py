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
the command.  Every work cap the walk hits and every function whose HLIL cannot
be read is counted, logged at warn level and handed to the core as a
``warnings`` / ``truncated`` note, so a partial collection is never presented
as complete.

Flags are taken by position: only the constant ``Options`` argument of an open
routine (:data:`~.core.model.OPTIONS_PARAM_INDEX`) is passed on, never the
other arguments.  ``OBJECT_ATTRIBUTES.Attributes`` lives in a structure the
call receives by pointer and is not resolved here.  A guard is recorded only
when an ``AND`` or ``TEST_BIT`` tests the ``Flags`` (offset 2) or ``Control``
(offset 3) byte of an ``IO_STACK_LOCATION``.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

import binaryninja as bn

from .core.crossjoin import AmmResult, analyze
from .core.model import INITIATOR_CALLEES, OPTIONS_PARAM_INDEX, Limits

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
_MAX_UNWRAP = 8
_PROGRESS_EVERY = 64

#: ``IO_STACK_LOCATION`` byte offsets of the two flag bytes a guard may test.
_STACK_FIELD_OFFSETS = {2: "Flags", 3: "Control"}
#: Offset of ``Irp->Tail.Overlay.CurrentStackLocation`` on x64 and on x86.
_CURRENT_STACK_LOCATION_OFFSETS = (0xB8, 0x60)
#: A value named like the current stack location (HLIL names the variable after the field).
_STACK_LOCATION_NAME = re.compile(r"StackLocation(?:_[0-9]+)?$")
#: Statement containers: their bodies are separate statements in ``hlil.instructions``.
_CONTAINER_OPS = frozenset(
    {
        "HLIL_BLOCK",
        "HLIL_IF",
        "HLIL_WHILE",
        "HLIL_DO_WHILE",
        "HLIL_FOR",
        "HLIL_SWITCH",
        "HLIL_CASE",
        "HLIL_WHILE_SSA",
        "HLIL_DO_WHILE_SSA",
        "HLIL_FOR_SSA",
    }
)
#: The expression operands of each container that are walked (never its bodies).
_CONTAINER_EXPRS = {
    "HLIL_IF": ("condition",),
    "HLIL_WHILE": ("condition",),
    "HLIL_DO_WHILE": ("condition",),
    "HLIL_WHILE_SSA": ("condition",),
    "HLIL_DO_WHILE_SSA": ("condition",),
    "HLIL_FOR": ("condition",),
    "HLIL_FOR_SSA": ("condition",),
    "HLIL_SWITCH": ("condition",),
}
#: Stores whose ``dest`` is a written location, not a read.
_ASSIGN_OPS = frozenset({"HLIL_ASSIGN", "HLIL_ASSIGN_MEM_SSA"})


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


class _Caps:
    """Counts of every cap hit and unreadable read during one collection."""

    def __init__(self) -> None:
        self.functions_over_cap = 0
        self.unreadable_hlil = 0
        self.instruction_cap = 0
        self.node_budget = 0
        self.depth_cap = 0
        self.operand_cap = 0

    def warnings(self) -> List[str]:
        notes = []
        if self.functions_over_cap:
            notes.append(
                f"at least {self.functions_over_cap} functions past the cap of {_MAX_FUNCTIONS} were not read"
            )
        if self.unreadable_hlil:
            notes.append(f"at least {self.unreadable_hlil} functions had no readable High Level IL and were skipped")
        if self.instruction_cap:
            notes.append(
                f"at least {self.instruction_cap} functions had more than {_MAX_INSTRUCTIONS_PER_FUNCTION} "
                "instructions; only that many were read"
            )
        if self.node_budget:
            notes.append(f"at least {self.node_budget} functions ran out of the per-function node budget")
        if self.depth_cap:
            notes.append(f"at least {self.depth_cap} expressions were nested deeper than {_MAX_DEPTH} and cut")
        if self.operand_cap:
            notes.append(
                f"at least {self.operand_cap} nodes had more than {_MAX_NODES_PER_INSTRUCTION} operands; "
                "only that many were read"
            )
        return notes


def _capped(items: List[Any], caps: Optional[_Caps]) -> List[Any]:
    if len(items) > _MAX_NODES_PER_INSTRUCTION:
        if caps is not None:
            caps.operand_cap += 1
        return items[:_MAX_NODES_PER_INSTRUCTION]
    return items


def _children(node: Any, caps: Optional[_Caps] = None) -> List[Any]:
    operands = _safe(lambda: list(node.operands), None)
    if operands is None:
        return []
    return _capped(operands, caps)


class _FunctionFacts:
    """Facts gathered from one function's High Level IL."""

    def __init__(self) -> None:
        self.call_sites: List[Dict[str, Any]] = []
        self.callees: List[str] = []
        self.prev_mode: bool = False
        self.guards: List[Dict[str, Any]] = []
        self.budget_hit = False


def _unwrap(node: Any) -> Any:
    """Strip zero/sign extension and low-part reads around a value."""
    for _ in range(_MAX_UNWRAP):
        if _op_name(node) not in ("HLIL_ZX", "HLIL_SX", "HLIL_LOW_PART"):
            return node
        inner = _safe(lambda n=node: n.src)
        if inner is None:
            return node
        node = inner
    return node


def _const_value(node: Any) -> Optional[int]:
    if _op_name(node) != "HLIL_CONST":
        return None
    return _int(_safe(lambda: node.constant))


def _is_stack_location(node: Any) -> bool:
    """Whether ``node`` is a pointer to (or value of) an ``IO_STACK_LOCATION``."""
    node = _unwrap(node)
    type_text = _safe(lambda: str(node.expr_type))
    if isinstance(type_text, str) and "IO_STACK_LOCATION" in type_text:
        return True
    text = _safe(lambda: str(node))
    if isinstance(text, str) and _STACK_LOCATION_NAME.search(text[-256:]):
        return True
    # The untyped form of IoGetCurrentIrpStackLocation: *(Irp + 0xb8).
    if _op_name(node) == "HLIL_DEREF":
        address = _safe(lambda: node.src)
        if _op_name(address) == "HLIL_ADD":
            for side in ("left", "right"):
                if _const_value(_safe(lambda a=address, s=side: getattr(a, s))) in _CURRENT_STACK_LOCATION_OFFSETS:
                    return True
    return False


def _stack_field(node: Any) -> Optional[str]:
    """``"Flags"`` or ``"Control"`` when ``node`` reads that byte of an ``IO_STACK_LOCATION``."""
    node = _unwrap(node)
    op = _op_name(node)
    if op in ("HLIL_DEREF_FIELD", "HLIL_STRUCT_FIELD"):
        offset = _int(_safe(lambda: node.offset))
        if offset in _STACK_FIELD_OFFSETS and _is_stack_location(_safe(lambda: node.src)):
            return _STACK_FIELD_OFFSETS[offset]
        return None
    if op == "HLIL_DEREF":
        address = _safe(lambda: node.src)
        if _op_name(address) != "HLIL_ADD":
            return None
        left = _safe(lambda: address.left)
        right = _safe(lambda: address.right)
        for base, offset_node in ((left, right), (right, left)):
            offset = _const_value(offset_node)
            if offset in _STACK_FIELD_OFFSETS and _is_stack_location(base):
                return _STACK_FIELD_OFFSETS[offset]
    return None


def _guard_of(node: Any, op: str) -> Optional[Dict[str, Any]]:
    """The guard an ``AND`` / ``TEST_BIT`` node records, or ``None`` when it tests no stack flag byte."""
    left = _safe(lambda: node.left)
    right = _safe(lambda: node.right)
    if op == "HLIL_TEST_BIT":
        # TEST_BIT(value, n) tests bit n: the constant is a bit position, not a mask.
        bit = _const_value(right)
        field = _stack_field(left) if bit is not None else None
        if field is None:
            return None
        return {"bit_tested": bit, "encoding": "bit_index", "field": field}
    for value, mask_node in ((left, right), (right, left)):
        mask = _const_value(mask_node)
        if mask is None:
            continue
        field = _stack_field(value)
        if field is not None:
            return {"bit_tested": mask, "encoding": "mask", "field": field}
    return None


def _visit(
    bv: Any, node: Any, facts: _FunctionFacts, depth: int, budget: List[int], caps: Optional[_Caps] = None
) -> None:
    if node is None:
        return
    if depth > _MAX_DEPTH:
        if caps is not None:
            caps.depth_cap += 1
        return
    if budget[0] <= 0:
        facts.budget_hit = True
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
                site: Dict[str, Any] = {"func": "", "callee": callee}
                options = _call_options(callee, node)
                if options is not None:
                    site["options"] = options
                facts.call_sites.append(site)
    elif op in ("HLIL_AND", "HLIL_TEST_BIT"):
        guard = _guard_of(node, op)
        if guard is not None:
            facts.guards.append(guard)
    if op in ("HLIL_STRUCT_FIELD", "HLIL_DEREF_FIELD", "HLIL_VAR", "HLIL_VAR_SSA"):
        text = _safe(lambda: str(node))
        if isinstance(text, str) and any(name in text for name in _PREV_MODE_NAMES):
            facts.prev_mode = True
    if op in _CONTAINER_OPS:
        # The bodies are separate statements in hlil.instructions; walk only the expressions.
        children = [_safe(lambda n=attr: getattr(node, n)) for attr in _CONTAINER_EXPRS.get(op, ())]
    elif op in _ASSIGN_OPS and _op_name(_safe(lambda: node.dest)):
        # A store such as ``Irp->RequestorMode = 0`` (a driver building its own IRP) is
        # not a previous-mode read: walk only the destination's address operands and
        # the source, never the destination node itself.
        children = _children(_safe(lambda: node.dest), caps) + [_safe(lambda: node.src)]
    else:
        children = _children(node, caps)
    for child in children:
        if _op_name(child):
            _visit(bv, child, facts, depth + 1, budget, caps)
        elif isinstance(child, (list, tuple)):
            for item in _capped(list(child), caps):
                if _op_name(item):
                    _visit(bv, item, facts, depth + 1, budget, caps)


def _call_options(callee: str, node: Any) -> Optional[int]:
    """The constant ``Options`` argument of an open routine, or ``None`` when it has none or it is not constant."""
    index = OPTIONS_PARAM_INDEX.get(callee)
    if index is None:
        return None
    params = _safe(lambda: list(node.params), []) or []
    if index >= len(params) or index >= _MAX_NODES_PER_INSTRUCTION:
        return None
    return _const_value(params[index])


def _instructions(func: Any, caps: Optional[_Caps] = None) -> Optional[List[Any]]:
    """The function's HLIL statements (capped), or ``None`` when its HLIL cannot be read."""
    hlil = _safe(lambda: func.hlil)
    if hlil is None:
        return None
    instructions = _safe(lambda: list(hlil.instructions), None)
    if instructions is None:
        return None
    if len(instructions) > _MAX_INSTRUCTIONS_PER_FUNCTION:
        if caps is not None:
            caps.instruction_cap += 1
        return instructions[:_MAX_INSTRUCTIONS_PER_FUNCTION]
    return instructions


def collect_driver_data(
    bv: Any,
    should_cancel: Optional[Callable[[], bool]] = None,
    progress: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, Any]:
    """Collect the driver analysis facts from ``bv`` as the mapping the core accepts.

    Reachability is left to the caller (the orchestrator path), so the mapping
    carries no ``reachability`` key; with none, the core treats every function
    as reachable and the pairing cap bounds the table.  ``progress``, when
    given, is called with ``(done, total)`` every few functions.  Every cap hit
    and every unreadable function is logged at warn level and returned as the
    ``warnings`` / ``truncated`` keys the core merges into its result.
    """
    call_sites: List[Dict[str, Any]] = []
    prev_mode_refs: List[Dict[str, Any]] = []
    guards: List[Dict[str, Any]] = []
    call_graph: Dict[str, List[str]] = {}
    caps = _Caps()
    functions = _safe(lambda: list(bv.functions), []) or []
    if len(functions) > _MAX_FUNCTIONS:
        caps.functions_over_cap = len(functions) - _MAX_FUNCTIONS
        functions = functions[:_MAX_FUNCTIONS]
    total = len(functions)
    for done, func in enumerate(functions):
        if should_cancel is not None and _safe(should_cancel, False):
            break
        if progress is not None and done % _PROGRESS_EVERY == 0:
            _safe(lambda d=done: progress(d, total))
        name = _func_name(func)
        facts = _FunctionFacts()
        budget = [_MAX_NODES_PER_INSTRUCTION * 64]
        instructions = _instructions(func, caps)
        if instructions is None:
            caps.unreadable_hlil += 1
            instructions = []
        for instr in instructions:
            _visit(bv, instr, facts, 0, budget, caps)
        if facts.budget_hit:
            caps.node_budget += 1
        for site in facts.call_sites:
            site["func"] = name
            call_sites.append(site)
        if facts.prev_mode:
            prev_mode_refs.append({"func": name, "addr": _int(_safe(lambda: func.start))})
        for guard in facts.guards:
            guards.append(dict(guard, func=name))
        if facts.callees:
            call_graph[name] = facts.callees
    if progress is not None:
        _safe(lambda: progress(total, total))
    notes = caps.warnings()
    for note in notes:
        log("warn", note)
    return {
        "call_sites": call_sites,
        "prev_mode_refs": prev_mode_refs,
        "guards": guards,
        "call_graph": call_graph,
        "warnings": notes,
        "truncated": bool(notes),
    }


def analyze_view(bv: Any, limits: Optional[Limits] = None,
                 should_cancel: Optional[Callable[[], bool]] = None,
                 progress: Optional[Callable[[str], None]] = None) -> AmmResult:
    """Collect the facts from ``bv`` and compute the AMM pairing table.

    ``progress``, when given, receives a short status text for each stage.
    """

    def report(done: int, total: int) -> None:
        if progress is not None:
            progress(f"reading the functions ({done}/{total})")

    data = collect_driver_data(bv, should_cancel=should_cancel, progress=report)
    if progress is not None:
        _safe(lambda: progress("computing the pairing table"))
    return analyze(data, limits, should_cancel=should_cancel)
