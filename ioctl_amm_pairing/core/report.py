"""Render an :class:`~.crossjoin.AmmResult` as Markdown or plain text.

The report is pure text: it takes the result the core computed and formats it,
with no Binary Ninja dependency.  Counts affected by a cap are shown as
"at least N" and the warnings are listed verbatim, so a truncated analysis is
never presented as complete.
"""

from __future__ import annotations

from typing import List, Tuple

from .crossjoin import AmmResult, Pairing

__all__ = ("markdown_report", "summary_line", "text_report")

#: Escaped in Markdown cells and inline text: the characters that would change the
#: structure or emphasis of the line.  Structural characters such as hyphens and angle
#: brackets are left readable (names like ``Open -> IoCreateFileEx`` stay literal).
_MD_SPECIALS = "\\`*_|"


def _md_escape(text: str) -> str:
    out = []
    for ch in text:
        if ch in _MD_SPECIALS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _count(value: int, truncated: bool) -> str:
    return f"at least {value}" if truncated else str(value)


def summary_line(result: AmmResult) -> str:
    """One line naming how many pairings, initiators and vulnerable receivers were found."""
    pairings = _count(len(result.pairings), result.truncated)
    initiators = _count(len(result.initiators), result.truncated)
    receivers = _count(len(result.vulnerable_receivers), result.truncated)
    return (
        f"{pairings} access-mode-mismatch pairing(s) from {initiators} initiator(s) "
        f"and {receivers} unguarded receiver(s)"
    )


def _pairing_rows(pairings: Tuple[Pairing, ...]) -> List[Tuple[str, str, str, str]]:
    rows = []
    for pairing in pairings:
        rows.append(
            (
                f"{pairing.initiator.func} -> {pairing.initiator.callee}",
                pairing.receiver.func,
                "yes" if pairing.direct else "indirect",
                pairing.missing_guard,
            )
        )
    return rows


def markdown_report(result: AmmResult, title: str) -> str:
    """A Markdown report of the pairing table."""
    lines = [f"# {_md_escape(title)}", "", summary_line(result), ""]
    if result.truncated:
        lines.append("> Note: a cap was reached; counts below are lower bounds (at least N).")
        lines.append("")
    if result.pairings:
        lines.append("## Candidate pairings")
        lines.append("")
        lines.append("| Initiator | Receiver | Direct path | Missing guard |")
        lines.append("| --- | --- | --- | --- |")
        for initiator, receiver, direct, missing in _pairing_rows(result.pairings):
            lines.append(
                f"| {_md_escape(initiator)} | {_md_escape(receiver)} | {direct} | {_md_escape(missing)} |"
            )
        lines.append("")
    else:
        lines.append("No access-mode-mismatch pairings were found.")
        lines.append("")
    lines.append("## Initiators (forced access-check opens)")
    lines.append("")
    if result.initiators:
        for initiator in result.initiators:
            lines.append(
                f"- {_md_escape(initiator.func)} calls {_md_escape(initiator.callee)} "
                f"with mask {initiator.mask:#x}"
            )
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Receivers (previous-mode branches)")
    lines.append("")
    if result.receivers:
        for receiver in result.receivers:
            state = "guarded" if receiver.guarded else "UNGUARDED (missing SL_FORCE_ACCESS_CHECK)"
            lines.append(f"- {_md_escape(receiver.func)}: {state}")
    else:
        lines.append("- none")
    lines.append("")
    if result.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warning in result.warnings:
            lines.append(f"- {_md_escape(warning)}")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def text_report(result: AmmResult, title: str) -> str:
    """A plain-text report of the pairing table (for logs and headless use)."""
    lines = [title, "=" * len(title), "", summary_line(result), ""]
    if result.truncated:
        lines.append("Note: a cap was reached; counts are lower bounds (at least N).")
        lines.append("")
    if result.pairings:
        lines.append("Candidate pairings:")
        for initiator, receiver, direct, missing in _pairing_rows(result.pairings):
            path = "direct" if direct == "yes" else "indirect"
            lines.append(f"  {initiator}  ==>  {receiver}  [{path}; missing {missing}]")
    else:
        lines.append("No access-mode-mismatch pairings were found.")
    lines.append("")
    lines.append(f"Initiators: {len(result.initiators)}")
    for initiator in result.initiators:
        lines.append(f"  {initiator.func} calls {initiator.callee} with mask {initiator.mask:#x}")
    lines.append(f"Receivers: {len(result.receivers)}")
    for receiver in result.receivers:
        state = "guarded" if receiver.guarded else "unguarded"
        lines.append(f"  {receiver.func}: {state}")
    if result.warnings:
        lines.append("")
        lines.append("Warnings:")
        for warning in result.warnings:
            lines.append(f"  {warning}")
    return "\n".join(lines).rstrip("\n") + "\n"
