"""Tests for the Markdown and plain-text report renderers."""

from __future__ import annotations

from ioctl_amm_pairing.core.crossjoin import analyze
from ioctl_amm_pairing.core.model import IO_FORCE_ACCESS_CHECK, Limits
from ioctl_amm_pairing.core.report import markdown_report, summary_line, text_report

FORCE = IO_FORCE_ACCESS_CHECK


def _result(reachability=True):
    doc = {
        "call_sites": [{"func": "Open", "callee": "IoCreateFileEx", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "Dispatch"}, {"func": "Safe"}],
        "guards": [{"func": "Safe", "bit_tested": 1}],
        "call_graph": {"DriverEntry": ["Open", "Dispatch"], "Open": ["Dispatch"]},
    }
    if reachability:
        doc["reachability"] = [{"from": "DriverEntry", "to": "Open"}, {"from": "DriverEntry", "to": "Dispatch"}]
    return analyze(doc)


def test_summary_line_counts():
    line = summary_line(_result())
    assert "1 access-mode-mismatch pairing(s)" in line
    assert "1 initiator(s)" in line and "1 unguarded receiver(s)" in line


def test_markdown_report_lists_the_pairing_table():
    md = markdown_report(_result(), "Driver")
    assert md.startswith("# Driver")
    assert "## Candidate pairings" in md
    assert "Open -> IoCreateFileEx" in md
    assert "SL_FORCE_ACCESS_CHECK" in md
    assert "## Initiators" in md and "## Receivers" in md
    assert "guarded" in md and "UNGUARDED" in md
    assert md.endswith("\n")


def test_markdown_report_for_empty_result():
    md = markdown_report(analyze({}), "Nothing")
    assert "No access-mode-mismatch pairings were found." in md
    assert "- none" in md


def test_text_report_direct_and_indirect_labels():
    direct = text_report(_result(reachability=True), "Driver")
    assert "==>" in direct and "[direct;" in direct
    indirect_doc = {
        "call_sites": [{"func": "Open", "callee": "IoCreateFileEx", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "Dispatch"}],
        "call_graph": {"DriverEntry": ["Open", "Dispatch"]},
        "reachability": [{"from": "DriverEntry", "to": "Open"}, {"from": "DriverEntry", "to": "Dispatch"}],
    }
    indirect = text_report(analyze(indirect_doc), "Driver")
    assert "[indirect;" in indirect


def test_reports_mark_truncation_and_warnings():
    doc = {
        "call_sites": [
            {"func": "O1", "callee": "IoCreateFile", "flag_args": [FORCE]},
            {"func": "O2", "callee": "IoCreateFile", "flag_args": [FORCE]},
        ],
        "prev_mode_refs": [{"func": "D1"}, {"func": "D2"}],
    }
    result = analyze(doc, Limits(max_pairings=1))
    md = markdown_report(result, "T")
    assert "at least 1" in md and "a cap was reached" in md
    assert "## Warnings" in md
    text = text_report(result, "T")
    assert "at least 1" in text and "Warnings:" in text


def test_markdown_escapes_special_characters_in_names():
    doc = {
        "call_sites": [{"func": "ns::a_b", "callee": "IoCreateFile", "flag_args": [FORCE]}],
        "prev_mode_refs": [{"func": "x*y"}],
    }
    md = markdown_report(analyze(doc), "Title_1")
    assert "ns::a\\_b" in md and "x\\*y" in md
    assert "Title\\_1" in md


def test_empty_text_report_has_a_no_findings_line():
    text = text_report(analyze({}), "Empty")
    assert "No access-mode-mismatch pairings were found." in text
    assert "Initiators: 0" in text and "Receivers: 0" in text
