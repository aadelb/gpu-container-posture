"""Rendering (rich table / JSON) and exit-code policy."""

from __future__ import annotations

import json
from collections.abc import Sequence

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from gpu_posture import __version__
from gpu_posture.advisories import Advisory
from gpu_posture.models import Finding, Severity, Status, count_by_status, severity_from_label

_SEVERITY_STYLES = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_STATUS_STYLES = {
    Status.FAIL: "bold red",
    Status.PASS: "green",
    Status.UNKNOWN: "magenta",
}


def exit_code(findings: Sequence[Finding], fail_on: str) -> int:
    threshold = severity_from_label(fail_on)
    breached = any(f.status is Status.FAIL and f.severity >= threshold for f in findings)
    return 1 if breached else 0


def build_findings_table(findings: Sequence[Finding]) -> Table:
    table = Table(
        title="gpu-posture: GPU container host posture",
        title_justify="left",
        box=box.SIMPLE_HEAD,
    )
    table.add_column("check", style="bold", no_wrap=True)
    table.add_column("severity")
    table.add_column("status")
    table.add_column("detail", overflow="fold")
    for finding in sorted(findings, key=lambda item: (-item.severity, item.check_id)):
        detail = finding.summary
        if finding.evidence:
            detail += f"\n{finding.evidence}"
        if finding.remediation:
            detail += f"\nremediation: {finding.remediation}"
        # Summaries, evidence and remediations quote host-derived strings
        # (container names, env, tool output); escape them so square brackets
        # render literally instead of being parsed as rich tags (or raising
        # MarkupError on a stray [/]).
        table.add_row(
            finding.check_id,
            f"[{_SEVERITY_STYLES[finding.severity]}]{finding.severity.label()}[/]",
            f"[{_STATUS_STYLES[finding.status]}]{finding.status.value!s}[/]",
            escape(detail),
        )
    return table


def render_table(console: Console, findings: Sequence[Finding], fail_on: str) -> None:
    console.print(build_findings_table(findings))
    counts = count_by_status(findings)
    code = exit_code(findings, fail_on)
    verdict = "threshold breached" if code else "below threshold"
    console.print(
        f"{counts['fail']} fail, {counts['unknown']} unknown, {counts['pass']} pass "
        f"— fail-on: {fail_on} ({verdict}, exit {code})"
    )


def render_json(findings: Sequence[Finding], fail_on: str) -> str:
    payload = {
        "tool": "gpu-posture",
        "version": __version__,
        "fail_on": fail_on,
        "summary": count_by_status(findings),
        "exit_code": exit_code(findings, fail_on),
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2)


def build_advisories_table(advisories: Sequence[Advisory]) -> Table:
    table = Table(
        title="Bundled advisories (data, not a live feed)",
        title_justify="left",
        box=box.SIMPLE_HEAD,
    )
    table.add_column("id", style="bold", no_wrap=True)
    table.add_column("affected")
    table.add_column("fixed")
    table.add_column("cvss")
    table.add_column("source", overflow="fold")
    for advisory in advisories:
        table.add_row(
            advisory.advisory_id,
            advisory.affected,
            str(advisory.fixed_version),
            str(advisory.cvss) if advisory.cvss is not None else "—",
            advisory.source,
        )
    return table
