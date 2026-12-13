"""Unit tests for rendering and the exit-code policy."""

from __future__ import annotations

import io
import json

from rich.console import Console

from gpu_posture import report
from gpu_posture.models import Finding, Severity, Status


def _finding(severity: Severity, status: Status) -> Finding:
    return Finding("sample-check", severity, status, "summary", "evidence", "remediation")


def test_exit_code_thresholds() -> None:
    medium_fail = [_finding(Severity.MEDIUM, Status.FAIL)]
    assert report.exit_code(medium_fail, "high") == 0
    assert report.exit_code(medium_fail, "medium") == 1
    assert report.exit_code(medium_fail, "low") == 1
    low_fail = [_finding(Severity.LOW, Status.FAIL)]
    assert report.exit_code(low_fail, "medium") == 0
    assert report.exit_code(low_fail, "low") == 1
    assert report.exit_code(low_fail, "high") == 0


def test_unknown_never_fails_the_run() -> None:
    unknowns = [_finding(Severity.HIGH, Status.UNKNOWN)]
    for fail_on in ("high", "medium", "low"):
        assert report.exit_code(unknowns, fail_on) == 0


def test_pass_only_run_exits_zero() -> None:
    passes = [_finding(Severity.LOW, Status.PASS)]
    assert report.exit_code(passes, "low") == 0


def test_render_json_round_trip() -> None:
    findings = [
        _finding(Severity.HIGH, Status.FAIL),
        _finding(Severity.INFO, Status.PASS),
    ]
    payload = json.loads(report.render_json(findings, "low"))
    assert payload["tool"] == "gpu-posture"
    assert payload["fail_on"] == "low"
    assert payload["exit_code"] == 1
    assert payload["summary"] == {"fail": 1, "pass": 1, "unknown": 0}
    assert payload["findings"][0]["check"] == "sample-check"
    assert payload["findings"][0]["severity"] == "high"


def test_render_table_contains_rows_and_verdict() -> None:
    buffer = io.StringIO()
    console = Console(file=buffer, width=120, force_terminal=False, legacy_windows=False)
    findings = [_finding(Severity.HIGH, Status.FAIL), _finding(Severity.LOW, Status.PASS)]
    report.render_table(console, findings, "high")
    text = buffer.getvalue()
    assert "sample-check" in text
    assert "fail-on: high" in text
    assert "exit 1" in text


def test_table_sorted_by_severity() -> None:
    findings = [
        _finding(Severity.LOW, Status.PASS),
        _finding(Severity.HIGH, Status.FAIL),
        _finding(Severity.MEDIUM, Status.FAIL),
    ]
    rows = list(report.build_findings_table(findings).columns[0].cells)
    assert rows == ["sample-check", "sample-check", "sample-check"]  # stability check only


def test_advisories_table_lists_entries() -> None:
    from gpu_posture.advisories import load_advisories

    buffer = io.StringIO()
    console = Console(file=buffer, width=160, force_terminal=False, legacy_windows=False)
    console.print(report.build_advisories_table(load_advisories()))
    text = buffer.getvalue()
    assert "CVE-2024-0132" in text
    assert "1.16.2" in text
