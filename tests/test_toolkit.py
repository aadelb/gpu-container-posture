"""Unit tests for the toolkit version check."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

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


def test_unknown_remediation_does_not_suggest_root(tmp_path: Path) -> None:
    # dpkg/rpm queries never need root, so the remediation must not ask for it.
    host = FakeHostView(write_host(tmp_path))
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.UNKNOWN
    assert "root" not in finding.remediation
    assert "nvidia-ctk" in finding.remediation
    assert "dpkg" in finding.remediation


def test_no_advisories_loaded_is_unknown_not_misleading_pass(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "nvidia-ctk --version": {
                    "returncode": 0,
                    "stdout": "NVIDIA Container Toolkit CLI version 1.17.8\n",
                    "stderr": "",
                }
            },
        )
    )
    (finding,) = toolkit.run_checks(host, advisories=[])
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW
    assert "no advisories" in finding.evidence
    assert "newest bundled fix" not in finding.evidence


def test_remediation_restarts_running_containers_not_the_whole_runtime(
    weak_host: FakeHostView,
) -> None:
    # A toolkit upgrade needs no dockerd restart: new containers pick the new
    # binaries up per start, only running containers keep the old libraries.
    (finding,) = toolkit.run_checks(weak_host)
    assert finding.status is Status.FAIL
    assert "running GPU containers" in finding.remediation
    assert "restart the container runtime" not in finding.remediation


def test_unparseable_probe_output_is_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "nvidia-ctk --version": {
                    "returncode": 0,
                    "stdout": "cli built from source, version unknown\n",
                    "stderr": "",
                }
            },
        )
    )
    with caplog.at_level(logging.DEBUG, logger="gpu_posture.checks.toolkit"):
        version, source = toolkit.detect_toolkit_version(host)
    assert version is None
    assert source == ""
    assert any("cli built from source" in record.getMessage() for record in caplog.records)


def _version_host(tmp_path: Path, stdout: str, subdir: str = "v") -> FakeHostView:
    case_dir = tmp_path / subdir
    case_dir.mkdir()
    return FakeHostView(
        write_host(
            case_dir,
            commands={"nvidia-ctk --version": {"returncode": 0, "stdout": stdout, "stderr": ""}},
        )
    )


def test_pre_release_of_the_fix_is_flagged(tmp_path: Path) -> None:
    # 1.17.8-rc.1 predates the final 1.17.8 fix and must not be truncated
    # to a clean 1.17.8 (false PASS on every advisory fixed by 1.17.8).
    host = _version_host(tmp_path, "NVIDIA Container Toolkit CLI version 1.17.8-rc.1\n")
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.FAIL
    assert "1.17.8rc1" in finding.summary


def test_next_branch_pre_release_flagged_via_also_affected(tmp_path: Path) -> None:
    # 1.18.0-rc.1 sorts ABOVE the 1.17.8 fix yet was affected by
    # CVE-2025-23266; the advisory's also-affected list must catch it.
    host = _version_host(tmp_path, "NVIDIA Container Toolkit CLI version 1.18.0-rc.1\n")
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.FAIL
    assert "CVE-2025-23266" in finding.evidence


def test_package_query_preferred_over_container_cli(tmp_path: Path) -> None:
    # nvidia-container-cli reports the version-locked but different
    # libnvidia-container-tools package; the nvidia-container-toolkit
    # package record must win when both are available.
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "dpkg-query -W -f ${Version} nvidia-container-toolkit": {
                    "returncode": 0,
                    "stdout": "1.16.1-1\n",
                    "stderr": "",
                },
                "nvidia-container-cli --version": {
                    "returncode": 0,
                    "stdout": "NVIDIA container CLI: 1.17.3\n",
                    "stderr": "",
                },
            },
        )
    )
    (finding,) = toolkit.run_checks(host)
    assert finding.status is Status.FAIL
    assert "via dpkg-query" in finding.evidence
    assert "1.16.1" in finding.evidence
    assert "1.17.3" not in finding.evidence
