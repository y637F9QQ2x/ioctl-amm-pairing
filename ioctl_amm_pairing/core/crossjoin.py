"""Cross-join reachable Initiators to reachable vulnerable Receivers.

This is the analyzer's named research artifact: the Access-Mode-Mismatch
Initiator x Receiver pairing table.  A single forced-access-check open
(Initiator) or a single unguarded previous-mode branch (Receiver) is only a
primitive; the pairing of a reachable Initiator with a reachable Receiver that
omits ``SL_FORCE_ACCESS_CHECK`` is the chain that turns a standard-user request
into a SYSTEM-mode file operation (the CVE-2025-55680 class).

Reachability is the transitive closure, over the call graph plus the supplied
reachability edges, of the roots.  The roots are the endpoints of the
reachability edges when any are given (the functions an attacker-reachable
dispatch path touches); with no reachability data every known function is a
root, so the table is still produced and the cap, not a missing edge, bounds
it.

Every step is bounded: each closure uses a visited set capped at
``max_graph_nodes``, the Initiator and Receiver lists are capped, and the
cross-product is capped at ``max_pairings``.  The ``direct`` signal is computed
from reachability closures taken over whichever of the two endpoint sets is
smaller, and the total edge-relaxation work across every closure is capped at
``max_closure_work``; past that cap the ``direct`` flag is left at its
conservative default (``indirect``) for the remaining pairs.  When any cap drops
or under-reports data the result is marked truncated, a warning is recorded, and
counts are reported as "at least N" - a cut reachable set is never presented as
a clean "no pairings" result.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from .initiators import Initiator, find_initiators
from .model import DriverData, Limits, parse_driver
from .receivers import Receiver, find_receivers

__all__ = ("AmmResult", "Pairing", "analyze", "cross_join", "reachable_from", "reachable_set")


@dataclass(frozen=True)
class Pairing:
    """One Initiator x Receiver candidate in the pairing table."""

    initiator: Initiator
    receiver: Receiver
    direct: bool
    """Whether a directed path runs from the Initiator's function to the Receiver's."""
    missing_guard: str


@dataclass(frozen=True)
class AmmResult:
    """The pairing table and the evidence it was built from."""

    initiators: Tuple[Initiator, ...]
    receivers: Tuple[Receiver, ...]
    pairings: Tuple[Pairing, ...]
    reachable: frozenset = field(default_factory=frozenset)
    warnings: Tuple[str, ...] = ()
    truncated: bool = False

    @property
    def vulnerable_receivers(self) -> Tuple[Receiver, ...]:
        return tuple(receiver for receiver in self.receivers if not receiver.guarded)

    @property
    def empty(self) -> bool:
        return not self.pairings


def _adjacency(driver: DriverData, limits: Limits) -> Tuple[Dict[str, Tuple[str, ...]], int]:
    """Call-graph adjacency merged with the reachability edges, bounded per node.

    Returns the graph and the number of distinct edges dropped at the per-node
    cap, so the caller can report the loss instead of hiding it.
    """
    graph: Dict[str, List[str]] = {}
    known: Dict[str, Set[str]] = {}
    dropped = [0]

    def add(source: str, target: str) -> None:
        bucket = graph.setdefault(source, [])
        seen = known.setdefault(source, set())
        if target in seen:
            return
        seen.add(target)
        if len(bucket) >= limits.max_edges_per_node:
            dropped[0] += 1
            return
        bucket.append(target)

    for caller, callees in driver.call_graph.items():
        for callee in callees:
            add(caller, callee)
    for source, target in driver.reachability:
        add(source, target)
    return {source: tuple(targets) for source, targets in graph.items()}, dropped[0]


def _closure(
    roots: Iterable[str],
    graph: Mapping[str, Tuple[str, ...]],
    limits: Limits,
    budget: Optional[List[int]] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> Tuple[frozenset, bool]:
    """:func:`_closure_ex` without the cancellation flag."""
    visited, cut, _cancelled = _closure_ex(roots, graph, limits, budget, should_cancel)
    return visited, cut


def _closure_ex(
    roots: Iterable[str],
    graph: Mapping[str, Tuple[str, ...]],
    limits: Limits,
    budget: Optional[List[int]] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> Tuple[frozenset, bool, bool]:
    """The transitive closure of ``roots`` over ``graph`` (roots included), bounded.

    Returns the visited set and a ``cut`` flag that is ``True`` when the walk
    stopped early - because the visited set reached ``max_graph_nodes``, because
    the shared ``budget`` of edge relaxations ran out, or because
    ``should_cancel`` fired.  A cut closure may under-report reachability, so the
    caller treats the flag as a truncation signal rather than silently trusting
    a short result.  ``budget`` (when given) is a one-element list decremented
    once per edge examined and shared across calls, so the total traversal work
    is bounded no matter how many closures are taken.  The third value is
    ``True`` when the walk stopped because ``should_cancel`` fired.
    """
    visited: Set[str] = set()
    queue: deque = deque()
    for root in roots:
        if root not in visited:
            visited.add(root)
            queue.append(root)
            if len(visited) >= limits.max_graph_nodes:
                return frozenset(visited), True, False
    cut = False
    while queue:
        if should_cancel is not None and should_cancel():
            return frozenset(visited), True, True
        current = queue.popleft()
        for target in graph.get(current, ()):
            if budget is not None:
                if budget[0] <= 0:
                    cut = True
                    break
                budget[0] -= 1
            if target not in visited:
                visited.add(target)
                if len(visited) >= limits.max_graph_nodes:
                    return frozenset(visited), True, False
                queue.append(target)
        else:
            continue
        break
    return frozenset(visited), cut, False


def reachable_from(roots, graph: Mapping[str, Tuple[str, ...]], limits: Limits) -> frozenset:
    """The transitive closure of ``roots`` over ``graph`` (including the roots), bounded.

    Stops once the visited set reaches ``max_graph_nodes``.  Use
    :func:`cross_join`, which detects and reports a cut; this helper returns only
    the set for callers that already handle a capped closure.
    """
    return _closure(roots, graph, limits)[0]


def _roots(driver: DriverData) -> List[str]:
    """The closure roots: the reachability endpoints, or every function when none."""
    if driver.reachability:
        roots: List[str] = []
        seen: Set[str] = set()
        for source, target in driver.reachability:
            for name in (source, target):
                if name not in seen:
                    seen.add(name)
                    roots.append(name)
        return roots
    return list(driver.functions())


def reachable_set(driver: DriverData, limits: Optional[Limits] = None) -> frozenset:
    """The functions reachable from the roots (reachability endpoints, else all functions)."""
    limits = limits or Limits()
    graph, _dropped = _adjacency(driver, limits)
    return _closure(_roots(driver), graph, limits)[0]


def _reverse(graph: Mapping[str, Tuple[str, ...]], limits: Limits) -> Dict[str, Tuple[str, ...]]:
    """The edge-reversed adjacency.

    The in-degree is not capped: the reversed graph holds exactly the forward
    edges (already bounded per source), so a cap here would only drop edges and
    make the backward ``direct`` answer differ from the forward one.
    """
    rev: Dict[str, List[str]] = {}
    seen: Dict[str, Set[str]] = {}
    for source, targets in graph.items():
        for target in targets:
            bucket = rev.setdefault(target, [])
            known = seen.setdefault(target, set())
            if source in known:
                continue
            known.add(source)
            bucket.append(source)
    return {node: tuple(sources) for node, sources in rev.items()}


def cross_join(
    driver: DriverData,
    initiators: Tuple[Initiator, ...],
    receivers: Tuple[Receiver, ...],
    limits: Optional[Limits] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
) -> AmmResult:
    """Pair every reachable Initiator with every reachable vulnerable Receiver, bounded.

    The ``direct`` flag of a pairing records whether a directed path runs from
    the Initiator's function to the Receiver's (the stronger signal).  It is
    computed from reachability closures taken over whichever endpoint set
    (Initiator functions or Receiver functions) is smaller and cached per
    function, and every closure draws from one shared ``max_closure_work`` edge
    budget, so the work does not grow with the product of the two set sizes.
    When the budget runs out the remaining ``direct`` flags stay at their
    conservative default (indirect) and the result is marked truncated.
    """
    limits = limits or Limits()
    graph, dropped_edges = _adjacency(driver, limits)
    reachable, reach_cut, reach_cancelled = _closure_ex(
        _roots(driver), graph, limits, should_cancel=should_cancel
    )

    collector_warnings: List[str] = []
    truncated = driver.truncated
    if dropped_edges:
        collector_warnings.append(
            f"at least {dropped_edges} edges were dropped at the per-node cap of {limits.max_edges_per_node}; "
            "reachability and the direct signal may be under-reported"
        )
        truncated = True
    cancelled = reach_cancelled
    if reach_cancelled:
        collector_warnings.append(
            "analysis cancelled while computing the reachable-function set; the pairing table is partial "
            f"(at least {len(reachable)} functions considered)"
        )
        truncated = True
    elif reach_cut:
        collector_warnings.append(
            f"the reachable-function set reached the cap of {limits.max_graph_nodes} functions; "
            f"the pairing table is partial (at least {len(reachable)} functions considered)"
        )
        truncated = True

    reach_initiators = [i for i in initiators if i.func in reachable]
    reach_receivers = [r for r in receivers if (not r.guarded) and r.func in reachable]

    if len(reach_initiators) > limits.max_initiators:
        collector_warnings.append(
            f"more than {limits.max_initiators} reachable initiators; paired at least that many"
        )
        truncated = True
        reach_initiators = reach_initiators[: limits.max_initiators]
    if len(reach_receivers) > limits.max_receivers:
        collector_warnings.append(
            f"more than {limits.max_receivers} reachable receivers; paired at least that many"
        )
        truncated = True
        reach_receivers = reach_receivers[: limits.max_receivers]

    # Compute the directed-path signal from the smaller endpoint set: a closure
    # per distinct function on that side, each drawing from one shared edge
    # budget.  Taking forward closures from Initiators and backward closures
    # from Receivers give the same answer (initiator reaches receiver), so the
    # cheaper direction is chosen; the budget bounds the total work regardless.
    init_funcs = {i.func for i in reach_initiators}
    recv_funcs = {r.func for r in reach_receivers}
    use_backward = len(recv_funcs) <= len(init_funcs)
    closure_graph = _reverse(graph, limits) if use_backward else graph
    budget = [limits.max_closure_work]
    closure_cache: Dict[str, frozenset] = {}
    budget_cut = [False]

    closure_cancelled = [False]

    def closure(func: str) -> frozenset:
        cached = closure_cache.get(func)
        if cached is None:
            cached, cut, stopped = _closure_ex((func,), closure_graph, limits, budget, should_cancel)
            closure_cache[func] = cached
            if stopped:
                closure_cancelled[0] = True
            elif cut:
                budget_cut[0] = True
        return cached

    def is_direct(initiator_func: str, receiver_func: str) -> bool:
        if use_backward:
            return initiator_func in closure(receiver_func)
        return receiver_func in closure(initiator_func)

    pairings: List[Pairing] = []
    capped = False
    for initiator in reach_initiators:
        if capped or cancelled or closure_cancelled[0]:
            break
        if should_cancel is not None and should_cancel():
            cancelled = True
            break
        for receiver in reach_receivers:
            if closure_cancelled[0]:
                break
            if len(pairings) >= limits.max_pairings:
                collector_warnings.append(
                    f"more than {limits.max_pairings} pairings; kept at least that many"
                )
                truncated = True
                capped = True
                break
            pairings.append(
                Pairing(
                    initiator=initiator,
                    receiver=receiver,
                    direct=is_direct(initiator.func, receiver.func),
                    missing_guard=receiver.missing_guard or "SL_FORCE_ACCESS_CHECK",
                )
            )

    if budget_cut[0]:
        collector_warnings.append(
            f"the reachability budget of {limits.max_closure_work} edges was exhausted; "
            "some pairings that may have a direct path are reported as indirect"
        )
        truncated = True
    if cancelled or closure_cancelled[0]:
        collector_warnings.append(
            f"analysis cancelled; results are partial (at least {len(pairings)} pairings)"
        )
        truncated = True

    return AmmResult(
        initiators=initiators,
        receivers=receivers,
        pairings=tuple(pairings),
        reachable=reachable,
        warnings=driver.warnings + tuple(collector_warnings),
        truncated=truncated,
    )


def analyze(data, limits: Optional[Limits] = None,
            should_cancel: Optional[Callable[[], bool]] = None) -> AmmResult:
    """Parse a driver analysis document and compute the AMM pairing table.

    This is the top-level entry the orchestrator exposes as the
    ``ioctl_amm_pairing`` tool: ``data`` is the mapping of Binary Ninja analysis
    facts described in :func:`~.model.parse_driver`.  ``should_cancel``, when
    supplied, is polled during the cross-join so a long run stops promptly.
    """
    limits = limits or Limits()
    driver = parse_driver(data, limits)
    initiators = find_initiators(driver)
    receivers = find_receivers(driver)
    return cross_join(driver, initiators, receivers, limits, should_cancel=should_cancel)
