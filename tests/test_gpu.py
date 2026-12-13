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
                "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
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


def _gpu_host(
    tmp_path: Path, subdir: str, mig: str, persistence: str, apps: str, ps_owner: str | None
) -> FakeHostView:
    case_dir = tmp_path / subdir
    case_dir.mkdir()
    commands: dict = {
        "nvidia-smi --query-gpu=driver_version --format=csv,noheader": {
            "returncode": 0,
            "stdout": "535.104.05\n",
            "stderr": "",
        },
        "nvidia-smi --query-gpu=persistence_mode --format=csv,noheader": {
            "returncode": 0,
            "stdout": persistence,
            "stderr": "",
        },
        "nvidia-smi --query-gpu=mig.mode.current --format=csv,noheader": {
            "returncode": 0,
            "stdout": mig,
            "stderr": "",
        },
        "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
            "returncode": 0,
            "stdout": apps,
            "stderr": "",
        },
    }
    if ps_owner is not None:
        commands["ps -o user:64= -p 4242"] = {
            "returncode": 0,
            "stdout": ps_owner,
            "stderr": "",
        }
    return FakeHostView(write_host(case_dir, commands=commands))


def test_mig_bracketed_na_is_not_disabled(tmp_path: Path) -> None:
    # Real nvidia-smi prints "[N/A]" (brackets included) on GPUs without
    # MIG support; that must be "not reported", not "disabled" (a FAIL).
    for index, value in enumerate(("[N/A]\n", "[Not Supported]\n")):
        host = _gpu_host(tmp_path, f"mig-na-{index}", value, "Enabled\n", "", None)
        mig = by_id(host)["gpu-mig-mode"]
        assert mig.status is Status.PASS, value
        assert mig.severity is Severity.INFO
        assert "not reported" in mig.summary


def test_persistence_bracketed_na_is_not_reported_as_enabled(tmp_path: Path) -> None:
    host = _gpu_host(tmp_path, "persist-na", "Disabled\n", "[N/A]\n", "", None)
    finding = by_id(host)["gpu-persistence-mode"]
    assert finding.status is Status.PASS
    assert finding.severity is Severity.INFO
    assert "not reported" in finding.summary


def test_mixed_mig_disabled_and_na_counts_disabled(tmp_path: Path) -> None:
    host = _gpu_host(tmp_path, "mig-mixed", "Disabled\n[N/A]\n", "Enabled\n", "", None)
    finding = by_id(host)["gpu-mig-mode"]
    assert finding.status is Status.FAIL
    assert "1 of 2" in finding.summary


def test_single_tenant_processes_pass_regardless_of_auditor(tmp_path: Path) -> None:
    # The only GPU workload is alice; the auditor (tester) is someone else.
    # A single tenant per device is not a sharing finding.
    host = _gpu_host(
        tmp_path,
        "single",
        "Enabled\n",
        "Enabled\n",
        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n",
        "alice",
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.PASS
    assert finding.severity is Severity.INFO


def test_processes_of_two_accounts_on_one_gpu_fail(tmp_path: Path) -> None:
    case_dir = tmp_path / "multi"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(
            case_dir,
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
                    "stdout": "Enabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": (
                        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n"
                        "GPU-aaa11111-1111-1111-1111-111111111111, 6200, triton\n"
                    ),
                    "stderr": "",
                },
                "ps -o user:64= -p 4242": {
                    "returncode": 0,
                    "stdout": "alice\n",
                    "stderr": "",
                },
                "ps -o user:64= -p 6200": {"returncode": 0, "stdout": "bob\n", "stderr": ""},
            },
        )
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.MEDIUM
    assert "alice" in finding.summary and "bob" in finding.summary
    assert "share one device" in finding.summary


def test_two_tenants_on_separate_gpus_pass(tmp_path: Path) -> None:
    # alice pinned to GPU 0 and bob pinned to GPU 1 is the check's own
    # remediation ("separate tenants per GPU"); host-wide account pooling
    # must not fail it.
    case_dir = tmp_path / "separate"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "nvidia-smi --query-gpu=driver_version --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "535.104.05\n535.104.05\n",
                    "stderr": "",
                },
                "nvidia-smi --query-gpu=persistence_mode --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "Enabled\nEnabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-gpu=mig.mode.current --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": "Enabled\nEnabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": (
                        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n"
                        "GPU-bbb22222-2222-2222-2222-222222222222, 6200, triton\n"
                    ),
                    "stderr": "",
                },
                "ps -o user:64= -p 4242": {
                    "returncode": 0,
                    "stdout": "alice\n",
                    "stderr": "",
                },
                "ps -o user:64= -p 6200": {"returncode": 0, "stdout": "bob\n", "stderr": ""},
            },
        )
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.PASS
    assert finding.severity is Severity.INFO
    assert "per device" in finding.summary


def test_long_usernames_stay_distinct(tmp_path: Path) -> None:
    # procps truncates ps -o user= to 8 columns (tenant-+); the checker must
    # request a wide column (user:64=) so long tenant names stay distinct.
    case_dir = tmp_path / "long-names"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(
            case_dir,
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
                    "stdout": "Enabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": (
                        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n"
                        "GPU-aaa11111-1111-1111-1111-111111111111, 6200, triton\n"
                    ),
                    "stderr": "",
                },
                "ps -o user:64= -p 4242": {
                    "returncode": 0,
                    "stdout": "tenant-alpha\n",
                    "stderr": "",
                },
                "ps -o user:64= -p 6200": {
                    "returncode": 0,
                    "stdout": "tenant-beta\n",
                    "stderr": "",
                },
            },
        )
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.FAIL
    assert "tenant-alpha" in finding.summary and "tenant-beta" in finding.summary


def test_hidden_process_owner_reports_unknown(tmp_path: Path) -> None:
    # hidepid(2) hides other users' processes: ps cannot attribute the pid,
    # and a silent PASS would overstate isolation.
    host = _gpu_host(
        tmp_path,
        "hidden",
        "Enabled\n",
        "Enabled\n",
        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n",
        None,
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW
    assert "hidepid" in finding.evidence


def test_root_coresident_with_tenant_is_surfaced(tmp_path: Path) -> None:
    # A root workload next to the single tenant is still a co-resident the
    # summary must not hide behind "single non-root account".
    case_dir = tmp_path / "root-coresident"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(
            case_dir,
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
                    "stdout": "Enabled\n",
                    "stderr": "",
                },
                "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name --format=csv,noheader": {
                    "returncode": 0,
                    "stdout": (
                        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, python\n"
                        "GPU-aaa11111-1111-1111-1111-111111111111, 5100, dcgm\n"
                    ),
                    "stderr": "",
                },
                "ps -o user:64= -p 4242": {
                    "returncode": 0,
                    "stdout": "alice\n",
                    "stderr": "",
                },
                "ps -o user:64= -p 5100": {"returncode": 0, "stdout": "root\n", "stderr": ""},
            },
        )
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.PASS
    assert "root" in finding.summary
    assert "single non-root account per device" in finding.summary


def test_root_only_processes_report_attribution_limit(tmp_path: Path) -> None:
    host = _gpu_host(
        tmp_path,
        "rootonly",
        "Enabled\n",
        "Enabled\n",
        "GPU-aaa11111-1111-1111-1111-111111111111, 4242, dcgm\n",
        "root",
    )
    finding = by_id(host)["gpu-process-isolation"]
    assert finding.status is Status.PASS
    assert "root" in finding.summary
    assert "attribution" in finding.summary
