"""Finding, severity and status models shared by every check."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum, StrEnum


class Severity(IntEnum):
    """Weight of a finding; higher values are more severe and sort first."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40

    def label(self) -> str:
        return self.name.lower()


class Status(StrEnum):
    """Outcome of an individual check."""

    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


def severity_from_label(label: str) -> Severity:
    """Translate a CLI label such as ``high`` into a :class:`Severity`."""
    for severity in Severity:
        if severity.label() == label:
            return severity
    raise ValueError(f"unknown severity label: {label!r}")


@dataclass(frozen=True, slots=True)
class Finding:
    """One posture observation: a check outcome with evidence and a fix."""

    check_id: str
    severity: Severity
    status: Status
    summary: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "check": self.check_id,
            "severity": self.severity.label(),
            "status": str(self.status.value),
            "summary": self.summary,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def count_by_status(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {"fail": 0, "pass": 0, "unknown": 0}
    for finding in findings:
        counts[str(finding.status.value)] += 1
    return counts
