"""Unit tests for GPU host checks."""

from __future__ import annotations

from pathlib import Path

from gpu_posture.checks import gpu
from gpu_posture.models import Severity, Status
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def by_id(host: FakeHostView) -> dict[str, object]:
    return {f.check_id: f for f in gpu.run_checks(host)}  # type: ignore[misc]


def test_weak_host_gpu_findings(weak_host: FakeHostView) -> None:
    findings = by_id(weak_host)
    driver = findings["gpu-driver"]
    assert driver.status is Status.PASS
    assert driver.severity is Severity.INFO
    assert "550.54.15" in driver.summary
    assert findings["gpu-persistence-mode"].status is Status.FAIL
    assert findings["gpu-persistence-mode"].severity is Severity.LOW
    assert findings["gpu-mig-mode"].status is Status.FAIL
    isolation = findings["gpu-process-isolation"]
    assert isolation.status is Status.FAIL
    assert isolation.severity is Severity.MEDIUM
    assert "alice" in isolation.summary
    assert "pid 4242" in isolation.evidence


def test_hardened_host_gpu_findings(hardened_host: FakeHostView) -> None:
    findings = by_id(hardened_host)
    assert findings["gpu-driver"].status is Status.PASS
    assert "565.57.01" in findings["gpu-driver"].summary
    assert findings["gpu-persistence-mode"].status is Status.PASS
    assert findings["gpu-mig-mode"].status is Status.PASS
    assert findings["gpu-process-isolation"].status is Status.PASS


def test_no_nvidia_smi_reports_unknown(tmp_path: Path) -> None:
    findings = by_id(FakeHostView(write_host(tmp_path)))
    finding = findings["gpu-driver"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW


def test_mig_not_applicable_is_informational(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "nvidia-smi --query-gpu=driver_version --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "535.104.05\n",
                    "stderr": "",
                },
                "nvidia-smi --query-gpu=persistence_mode --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "Enabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-gpu=mig.mode.current --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "N/A\n",
                    "stderr": "",
                },
                "nvidia-smi --query-compute-apps=pid,process_name --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "",
                    "stderr": "",
                },
            },
        )
    )
    findings = by_id(host)
    mig = findings["gpu-mig-mode"]
    assert mig.status is Status.PASS
    assert mig.severity is Severity.INFO
