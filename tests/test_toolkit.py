"""Unit tests for the toolkit version check."""

from __future__ import annotations

from pathlib import Path

from gpu_posture.checks import toolkit
from gpu_posture.models import Severity, Status
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def test_weak_host_toolkit_is_flagged_against_all_cves(weak_host: FakeHostView) -> None:
    (finding,) = toolkit.run_checks(weak_host)
    assert finding.check_id == "toolkit-version"
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.HIGH
    assert "1.15.1" in finding.evidence
    for cve in ("CVE-2024-0132", "CVE-2025-23359", "CVE-2025-23266"):
        assert cve in finding.evidence
    assert "1.17.8" in finding.remediation


def test_hardened_host_toolkit_passes(hardened_host: FakeHostView) -> None:
    (finding,) = toolkit.run_checks(hardened_host)
    assert finding.status is Status.PASS
    assert "1.17.8" in finding.evidence
    assert finding.remediation == ""


def test_unknown_when_nothing_detected(tmp_path: Path) -> None:
    host = FakeHostView(write_host(tmp_path))
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW


def test_dpkg_fallback_with_distro_revision(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "dpkg-query -W -f ${Version} nvidia-container-toolkit": {
                    "returncode": 0,
                    "stdout": "1.16.1-1\n",
                    "stderr": "",
                }
            },
        )
    )
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.FAIL
    assert "1.16.1" in finding.evidence
    assert "dpkg-query" in finding.evidence


def test_version_between_two_fixes_reports_only_relevant(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "nvidia-container-cli --version": {
                    "returncode": 0,
                    "stdout": "NVIDIA container CLI: 1.16.2\n",
                    "stderr": "",
                }
            },
        )
    )
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.FAIL
    # 1.16.2 is above the CVE-2024-0132 fix; only the two later CVEs apply
    # (the older id still appears inside CVE-2025-23359's title text).
    assert "fixed in 1.16.2" not in finding.evidence
    assert "fixed in 1.17.4" in finding.evidence
    assert "fixed in 1.17.8" in finding.evidence
    assert "2 bundled advisories" in finding.summary
