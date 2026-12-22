"""Data model and bounded parser for the driver analysis document.

The analyzer works over Binary Ninja analysis data that a caller supplies as a
plain JSON-shaped mapping (see :func:`parse_driver`).  The core never derives
this from raw bytes; it only validates and normalizes the structured facts the
caller collected (call-site flag constants, previous-mode reads, access-check
guards, the call graph and reachability edges).

Every field is bounds-checked.  A value of the wrong container type at the top
level raises :class:`~.errors.ParseError`; a malformed, duplicate or over-long
individual entry (a call-graph node's edge list included) is skipped with a
recorded warning; a document whose top-level containers hold more entries than
the element cap raises :class:`~.errors.LimitError`.  Every list is walked by a
bounded iterator that stops after examining its cap of items, so an all-invalid
or all-duplicate list cannot drive work proportional to its length.  No cap
silently drops data without a warning, and counts affected by a cap are reported
as "at least N".

Windows constants follow the public WDK and NT headers:

* ``SL_FORCE_ACCESS_CHECK`` (``0x01``) in ``IO_STACK_LOCATION.Flags`` on
  ``IRP_MJ_CREATE`` forces the create to be access-checked as user mode even
  when the requestor is kernel mode.
* ``OBJ_FORCE_ACCESS_CHECK`` (``0x400``) in ``OBJECT_ATTRIBUTES.Attributes``
  forces access checking on an object open.
* ``IO_FORCE_ACCESS_CHECK`` (``0x01``) is the ``IoCreateFileEx`` / ``IoCreateFile``
  ``Options`` bit that forces the open to be access-checked against the
  previous mode (and sets ``SL_FORCE_ACCESS_CHECK`` on the create IRP).

The caller supplies the flag integers it observed at each call site; the
classifier keys on these named bits, so the exact numeric values are not load
bearing for the cross-product itself.  A call site carries them by position:
``options`` is the open routine's ``Options`` (``Flags`` for the ``FltCreateFile*``
family) argument and ``obj_attributes`` is the ``OBJECT_ATTRIBUTES.Attributes``
value, so ``IO_FORCE_ACCESS_CHECK`` is read only from ``Options`` and
``OBJ_FORCE_ACCESS_CHECK`` only from ``Attributes`` (see
:data:`OPTIONS_PARAM_INDEX`).  The older ``flag_args`` list is still accepted
for callers that already pass only those two values.

A guard records which ``IO_STACK_LOCATION`` byte it tests (``field``: ``Flags``
or ``Control``, where ``0x01`` means ``SL_PENDING_RETURNED``) and how its
constant is encoded (``encoding``: ``mask`` for an ``AND`` mask, ``bit_index``
for a ``TEST_BIT`` bit position).

The document may also carry ``warnings`` (a list of strings) and ``truncated``
(a bool) from the collector that built it; they are merged into the result so a
cap the collector hit is never lost.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from .errors import LimitError, ParseError

__all__ = (
    "CallSite",
    "DriverData",
    "GUARD_ENCODINGS",
    "GUARD_FIELDS",
    "Guard",
    "IO_FORCE_ACCESS_CHECK",
    "INITIATOR_CALLEES",
    "Limits",
    "OBJ_FORCE_ACCESS_CHECK",
    "OPTIONS_PARAM_INDEX",
    "PrevModeRef",
    "SL_FORCE_ACCESS_CHECK",
    "parse_driver",
)

#: ``IoCreateFileEx`` / ``IoCreateFile`` ``Options`` bit that forces access checking.
IO_FORCE_ACCESS_CHECK = 0x01
#: ``OBJECT_ATTRIBUTES.Attributes`` bit that forces access checking on an open.
OBJ_FORCE_ACCESS_CHECK = 0x400
#: ``IO_STACK_LOCATION.Flags`` bit (``IRP_MJ_CREATE``) that forces a user-mode access check.
SL_FORCE_ACCESS_CHECK = 0x01

#: The NT file-open routines whose forced-access-check shape makes a call site an Initiator.
INITIATOR_CALLEES = frozenset(
    {
        "IoCreateFile",
        "IoCreateFileEx",
        "IoCreateFileSpecifyDeviceObjectHint",
        "FltCreateFile",
        "FltCreateFileEx",
        "FltCreateFileEx2",
        "ZwCreateFile",
        "NtCreateFile",
    }
)

#: Zero-based index of the ``Options`` (``Flags`` for ``FltCreateFile*``) parameter of each
#: open routine that has one, from the public WDK prototypes.  ``ZwCreateFile`` and
#: ``NtCreateFile`` take no such parameter, so ``IO_FORCE_ACCESS_CHECK`` is never derived
#: for them.
OPTIONS_PARAM_INDEX: Mapping[str, int] = MappingProxyType(
    {
        "IoCreateFile": 13,
        "IoCreateFileEx": 13,
        "IoCreateFileSpecifyDeviceObjectHint": 13,
        "FltCreateFile": 13,
        "FltCreateFileEx": 14,
        "FltCreateFileEx2": 14,
    }
)

#: How a guard's constant is encoded: an ``AND`` mask, or a ``TEST_BIT`` bit position.
GUARD_ENCODINGS = ("mask", "bit_index")
#: The ``IO_STACK_LOCATION`` byte a guard tests.
GUARD_FIELDS = ("Flags", "Control")

_U64 = (1 << 64) - 1


@dataclass(frozen=True)
class Limits:
    """Caps on the work a single parse and analysis may do.

    Each cap bounds the output functionally (the DoS guarantee is the bounded
    counts, not a clock).  Every parse loop examines at most its cap of items
    (``_bounded``), so work is bounded by the caps and not by the length of an
    all-invalid or all-duplicate list.  When a cap drops data the parser records
    a warning and marks the result truncated, and counts are reported as
    "at least N".

    ``max_closure_work`` bounds the cross-join's forward/backward reachability
    traversals: it is the total number of graph edges the closures may relax
    before the analyzer stops refining the ``direct`` signal (see
    :mod:`~.crossjoin`).
    """

    max_call_sites: int = 1 << 16
    max_prev_mode_refs: int = 1 << 16
    max_guards: int = 1 << 16
    max_graph_nodes: int = 1 << 16
    max_edges_per_node: int = 1 << 14
    max_reachability: int = 1 << 18
    max_flags_per_site: int = 256
    max_name_length: int = 512
    max_warnings: int = 64
    max_initiators: int = 4096
    max_receivers: int = 4096
    max_pairings: int = 1 << 14
    max_closure_work: int = 1 << 23

    def __post_init__(self) -> None:
        for name in (
            "max_call_sites",
            "max_prev_mode_refs",
            "max_guards",
            "max_graph_nodes",
            "max_edges_per_node",
            "max_reachability",
            "max_flags_per_site",
            "max_name_length",
            "max_warnings",
            "max_initiators",
            "max_receivers",
            "max_pairings",
            "max_closure_work",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive int, not {value!r}")


@dataclass(frozen=True)
class CallSite:
    """A resolved call to one of :data:`INITIATOR_CALLEES`.

    ``options`` is the constant ``Options`` argument and ``obj_attributes`` the
    ``OBJECT_ATTRIBUTES.Attributes`` value, each ``None`` when unknown.  When
    either is set the classifier reads the two bits by position.  ``flags`` is
    the older positionless form (a caller that passes only those two values);
    it is used only when neither positional value is set, and the classifier
    ORs it into one mask.
    """

    func: str
    callee: str
    flags: Tuple[int, ...]
    options: Optional[int] = None
    obj_attributes: Optional[int] = None

    @property
    def positional(self) -> bool:
        """Whether the site carries the flags by position (``options`` / ``obj_attributes``)."""
        return self.options is not None or self.obj_attributes is not None

    @property
    def mask(self) -> int:
        """The OR of every observed flag constant."""
        result = 0
        for flag in self.flags:
            result |= flag
        return result


@dataclass(frozen=True)
class PrevModeRef:
    """A read of ``Irp->RequestorMode`` or ``ExGetPreviousMode()`` that feeds a branch."""

    func: str
    addr: Optional[int] = None


@dataclass(frozen=True)
class Guard:
    """A bit test of ``IO_STACK_LOCATION.Flags`` (or ``Control``) in a handler.

    ``encoding`` says how ``bit_tested`` is encoded (``mask`` or ``bit_index``)
    and ``stack_field`` which byte is tested (``Flags`` or ``Control``).
    """

    func: str
    bit_tested: int
    encoding: str = "mask"
    stack_field: str = "Flags"

    @property
    def mask(self) -> int:
        """The tested bits as a mask (a bit index ``n`` becomes ``1 << n``; past 63, ``0``)."""
        if self.encoding == "bit_index":
            return 1 << self.bit_tested if self.bit_tested < 64 else 0
        return self.bit_tested


@dataclass(frozen=True)
class DriverData:
    """The normalized, bounded analysis facts for one driver."""

    call_sites: Tuple[CallSite, ...] = ()
    prev_mode_refs: Tuple[PrevModeRef, ...] = ()
    guards: Tuple[Guard, ...] = ()
    call_graph: Mapping[str, Tuple[str, ...]] = field(default_factory=dict)
    reachability: Tuple[Tuple[str, str], ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False

    def functions(self) -> Tuple[str, ...]:
        """Every distinct function name mentioned anywhere, in first-seen order."""
        order: Dict[str, None] = {}
        for site in self.call_sites:
            order.setdefault(site.func, None)
        for ref in self.prev_mode_refs:
            order.setdefault(ref.func, None)
        for guard in self.guards:
            order.setdefault(guard.func, None)
        for caller, callees in self.call_graph.items():
            order.setdefault(caller, None)
            for callee in callees:
                order.setdefault(callee, None)
        for source, target in self.reachability:
            order.setdefault(source, None)
            order.setdefault(target, None)
        return tuple(order)


class _Collector:
    """Gathers warnings up to the cap and records whether anything was dropped."""

    def __init__(self, limits: Limits) -> None:
        self._limits = limits
        self._warnings: List[str] = []
        self.truncated = False

    def warn(self, message: str) -> None:
        self.truncated = True
        if len(self._warnings) < self._limits.max_warnings:
            self._warnings.append(message)
        elif len(self._warnings) == self._limits.max_warnings:
            self._warnings.append("additional warnings were suppressed")

    @property
    def warnings(self) -> Tuple[str, ...]:
        return tuple(self._warnings)


def _require_mapping(data: Any) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise ParseError(f"the driver document must be a mapping, not {type(data).__name__}")
    return data


def _require_list(value: Any, where: str) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
        raise ParseError(f"must be a list, not {type(value).__name__}", where)
    return value


def _as_list(value: Any, where: str, collector: _Collector) -> Optional[Sequence[Any]]:
    """Coerce an individual (per-entry) list value, degrading instead of raising.

    Unlike :func:`_require_list` (used for the top-level list keys, where a wrong
    container type is a document-level error), this is for a single entry's
    nested list - a call-graph node's edge list.  A wrong type there is one
    malformed entry, so it is skipped with a warning and the rest of the document
    is kept, matching how every other per-entry defect is handled.
    """
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
        collector.warn(f"{where}: callee list must be a list, not {type(value).__name__}; skipped")
        return None
    return value


def _bounded(seq: Iterable[Any], cap: int, where: str, collector: _Collector) -> Iterator[Tuple[int, Any]]:
    """Yield ``(index, item)`` for at most ``cap`` items of ``seq``.

    The number of items a loop examines is bounded by ``cap`` regardless of how
    many of them pass validation, so a list made entirely of invalid or
    duplicate entries cannot drive work proportional to its length.  When the
    sequence has more than ``cap`` items the iterator records a warning (marking
    the result truncated) and stops, so the drop is never silent.
    """
    count = 0
    for index, item in enumerate(seq):
        if count >= cap:
            collector.warn(f"{where}: more than {cap} entries; examined at most that many")
            return
        count += 1
        yield index, item


def _name(value: Any, limits: Limits, collector: _Collector, where: str) -> Optional[str]:
    if not isinstance(value, str):
        collector.warn(f"{where}: name must be a string, not {type(value).__name__}")
        return None
    if not value:
        collector.warn(f"{where}: empty name skipped")
        return None
    if len(value) > limits.max_name_length:
        collector.warn(f"{where}: name over {limits.max_name_length} characters skipped")
        return None
    if any(ch in value for ch in "\x00\r\n"):
        collector.warn(f"{where}: name with a control character skipped")
        return None
    return value


def _uint(value: Any, collector: _Collector, where: str) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        collector.warn(f"{where}: expected an integer, not {type(value).__name__}")
        return None
    if value < 0 or value > _U64:
        collector.warn(f"{where}: integer out of the 0..2^64-1 range skipped")
        return None
    return value


def _entry(value: Any, collector: _Collector, where: str) -> Optional[Mapping[str, Any]]:
    if not isinstance(value, Mapping):
        collector.warn(f"{where}: entry must be a mapping, not {type(value).__name__}")
        return None
    return value


def _optional_uint(value: Any, collector: _Collector, where: str) -> Optional[int]:
    return None if value is None else _uint(value, collector, where)


def _flags(value: Any, limits: Limits, collector: _Collector, where: str) -> Tuple[int, ...]:
    items = value
    if items is None:
        return ()
    if isinstance(items, bool) or isinstance(items, int):
        items = [items]
    elif isinstance(items, (str, bytes, bytearray)) or not isinstance(items, (list, tuple)):
        collector.warn(f"{where}: flag_args must be a list of integers, not {type(value).__name__}")
        return ()
    flags: List[int] = []
    for index, raw in _bounded(items, limits.max_flags_per_site, f"{where}.flag_args", collector):
        parsed = _uint(raw, collector, f"{where}.flag_args[{index}]")
        if parsed is not None:
            flags.append(parsed)
    return tuple(flags)


def _parse_call_sites(data: Any, limits: Limits, collector: _Collector) -> Tuple[CallSite, ...]:
    out: List[CallSite] = []
    for index, raw in _bounded(_require_list(data, "call_sites"), limits.max_call_sites, "call_sites", collector):
        entry = _entry(raw, collector, f"call_sites[{index}]")
        if entry is None:
            continue
        func = _name(entry.get("func"), limits, collector, f"call_sites[{index}].func")
        callee = _name(entry.get("callee"), limits, collector, f"call_sites[{index}].callee")
        if func is None or callee is None:
            continue
        options = _optional_uint(entry.get("options"), collector, f"call_sites[{index}].options")
        obj_attributes = _optional_uint(
            entry.get("obj_attributes"), collector, f"call_sites[{index}].obj_attributes"
        )
        out.append(
            CallSite(
                func,
                callee,
                _flags(entry.get("flag_args"), limits, collector, f"call_sites[{index}]"),
                options,
                obj_attributes,
            )
        )
    return tuple(out)


def _parse_prev_mode_refs(data: Any, limits: Limits, collector: _Collector) -> Tuple[PrevModeRef, ...]:
    out: List[PrevModeRef] = []
    for index, raw in _bounded(
        _require_list(data, "prev_mode_refs"), limits.max_prev_mode_refs, "prev_mode_refs", collector
    ):
        entry = _entry(raw, collector, f"prev_mode_refs[{index}]")
        if entry is None:
            continue
        func = _name(entry.get("func"), limits, collector, f"prev_mode_refs[{index}].func")
        if func is None:
            continue
        addr_raw = entry.get("addr")
        addr = _uint(addr_raw, collector, f"prev_mode_refs[{index}].addr") if addr_raw is not None else None
        out.append(PrevModeRef(func, addr))
    return tuple(out)


def _parse_guards(data: Any, limits: Limits, collector: _Collector) -> Tuple[Guard, ...]:
    out: List[Guard] = []
    for index, raw in _bounded(_require_list(data, "guards"), limits.max_guards, "guards", collector):
        entry = _entry(raw, collector, f"guards[{index}]")
        if entry is None:
            continue
        func = _name(entry.get("func"), limits, collector, f"guards[{index}].func")
        bit = _uint(entry.get("bit_tested"), collector, f"guards[{index}].bit_tested")
        encoding = entry.get("encoding", "mask")
        stack_field = entry.get("field", "Flags")
        if encoding not in GUARD_ENCODINGS:
            collector.warn(f"guards[{index}].encoding must be one of {', '.join(GUARD_ENCODINGS)}; skipped")
            continue
        if stack_field not in GUARD_FIELDS:
            collector.warn(f"guards[{index}].field must be one of {', '.join(GUARD_FIELDS)}; skipped")
            continue
        if func is None or bit is None:
            continue
        out.append(Guard(func, bit, encoding, stack_field))
    return tuple(out)


def _merge_collection_notes(mapping: Mapping[str, Any], limits: Limits, collector: _Collector) -> None:
    """Merge the collector's own ``warnings`` / ``truncated`` into the result."""
    raw = mapping.get("warnings")
    if raw is not None:
        if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, (list, tuple)):
            collector.warn(f"warnings: must be a list of strings, not {type(raw).__name__}")
        else:
            for index, message in _bounded(raw, limits.max_warnings, "warnings", collector):
                if not isinstance(message, str):
                    collector.warn(f"warnings[{index}]: must be a string, not {type(message).__name__}")
                    continue
                collector.warn(message[: limits.max_name_length])
    flag = mapping.get("truncated")
    if flag is not None and not isinstance(flag, bool):
        collector.warn(f"truncated: must be a bool, not {type(flag).__name__}")
    elif flag:
        collector.truncated = True


def _parse_call_graph(data: Any, limits: Limits, collector: _Collector) -> Dict[str, Tuple[str, ...]]:
    if data is None:
        return {}
    if not isinstance(data, Mapping):
        raise ParseError(f"must be a mapping, not {type(data).__name__}", "call_graph")
    graph: Dict[str, Tuple[str, ...]] = {}
    for _node_index, (raw_caller, raw_callees) in _bounded(
        data.items(), limits.max_graph_nodes, "call_graph", collector
    ):
        caller = _name(raw_caller, limits, collector, "call_graph key")
        if caller is None:
            continue
        raw_list = _as_list(raw_callees, f"call_graph[{caller!r}]", collector)
        if raw_list is None:
            continue
        callees: List[str] = []
        seen = set()
        for index, raw_callee in _bounded(
            raw_list, limits.max_edges_per_node, f"call_graph[{caller!r}]", collector
        ):
            callee = _name(raw_callee, limits, collector, f"call_graph[{caller!r}][{index}]")
            if callee is None or callee in seen:
                continue
            seen.add(callee)
            callees.append(callee)
        existing = graph.get(caller)
        if existing is None:
            graph[caller] = tuple(callees)
        else:
            merged = list(existing)
            known = set(existing)
            for callee in callees:
                if callee not in known:
                    known.add(callee)
                    merged.append(callee)
            graph[caller] = tuple(merged)
    return graph


def _parse_reachability(data: Any, limits: Limits, collector: _Collector) -> Tuple[Tuple[str, str], ...]:
    out: List[Tuple[str, str]] = []
    seen = set()
    for index, raw in _bounded(_require_list(data, "reachability"), limits.max_reachability, "reachability", collector):
        source = target = None
        if isinstance(raw, Mapping):
            source = _name(raw.get("from"), limits, collector, f"reachability[{index}].from")
            target = _name(raw.get("to"), limits, collector, f"reachability[{index}].to")
        elif isinstance(raw, (list, tuple)) and len(raw) == 2:
            source = _name(raw[0], limits, collector, f"reachability[{index}][0]")
            target = _name(raw[1], limits, collector, f"reachability[{index}][1]")
        else:
            collector.warn(f"reachability[{index}]: entry must be a mapping or a 2-element list")
            continue
        if source is None or target is None:
            continue
        edge = (source, target)
        if edge in seen:
            continue
        seen.add(edge)
        out.append(edge)
    return tuple(out)


def _check_document_size(data: Any, limits: Limits) -> None:
    """Reject a document whose top-level containers alone exceed the element cap.

    This is a cheap structural guard (it never walks the whole document): it
    bounds how much work the entry-level parsers below can be asked to do.
    """
    total = 0
    cap = (
        limits.max_call_sites
        + limits.max_prev_mode_refs
        + limits.max_guards
        + limits.max_graph_nodes
        + limits.max_reachability
    ) * 4
    for key in ("call_sites", "prev_mode_refs", "guards", "reachability"):
        value = data.get(key)
        if isinstance(value, (list, tuple)):
            total += len(value)
    graph = data.get("call_graph")
    if isinstance(graph, Mapping):
        total += len(graph)
    if total > cap:
        raise LimitError(f"the driver document has {total} top-level entries, over the cap of {cap}")


def parse_driver(data: Any, limits: Optional[Limits] = None) -> DriverData:
    """Validate and normalize a driver analysis document into :class:`DriverData`.

    ``data`` is the mapping a caller built from Binary Ninja analysis (keys
    ``call_sites``, ``prev_mode_refs``, ``guards``, ``call_graph`` and
    ``reachability``; all optional).  A top-level value of the wrong container
    type raises :class:`~.errors.ParseError`; a document whose top-level
    containers hold more entries than the element cap raises
    :class:`~.errors.LimitError`; a malformed, duplicate or over-long individual
    entry (a call-graph node's edge list included) is skipped with a recorded
    warning (the result is marked truncated).  Each list is walked by a bounded
    iterator that examines at most its cap of items.
    """
    limits = limits or Limits()
    mapping = _require_mapping(data)
    _check_document_size(mapping, limits)
    collector = _Collector(limits)
    call_sites = _parse_call_sites(mapping.get("call_sites"), limits, collector)
    prev_mode_refs = _parse_prev_mode_refs(mapping.get("prev_mode_refs"), limits, collector)
    guards = _parse_guards(mapping.get("guards"), limits, collector)
    call_graph = _parse_call_graph(mapping.get("call_graph"), limits, collector)
    reachability = _parse_reachability(mapping.get("reachability"), limits, collector)
    _merge_collection_notes(mapping, limits, collector)
    return DriverData(
        call_sites=call_sites,
        prev_mode_refs=prev_mode_refs,
        guards=guards,
        call_graph=call_graph,
        reachability=reachability,
        warnings=collector.warnings,
        truncated=collector.truncated,
    )
