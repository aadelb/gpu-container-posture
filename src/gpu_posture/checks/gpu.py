"""GPU host posture: driver, persistence, MIG and process isolation (report-heavy)."""

from __future__ import annotations

import logging

from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)


def run_checks(view: HostView) -> list[Finding]:
    driver_values = _query_gpu(view, "driver_version")
    if driver_values is None:
        return [
            Finding(
                check_id="gpu-driver",
                severity=Severity.LOW,
                status=Status.UNKNOWN,
                summary="nvidia-smi unavailable: no NVIDIA driver detected or not readable",
                evidence="driver, persistence, MIG and GPU process checks were skipped",
                remediation="confirm the NVIDIA driver is installed and nvidia-smi runs",
            )
        ]
    findings = [_driver_finding(driver_values)]
    persistence = _query_gpu(view, "persistence_mode")
    if persistence is not None:
        findings.append(_persistence_finding(persistence))
    mig = _query_gpu(view, "mig.mode.current")
    if mig is not None:
        findings.append(_mig_finding(mig))
    findings.append(_gpu_processes_finding(view))
    return findings


def _query_gpu(view: HostView, field: str) -> list[str] | None:
    result = view.run(["nvidia-smi", f"--query-gpu={field}", "--format=csv,noheader"])
    if result is None or result.returncode != 0:
        stderr = result.stderr.strip() if result is not None else "nvidia-smi not found"
        logger.debug("nvidia-smi query %s failed: %s", field, stderr)
        return None
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _driver_finding(driver_values: list[str]) -> Finding:
    versions = sorted(set(driver_values))
    shown = ", ".join(versions)
    return Finding(
        check_id="gpu-driver",
        severity=Severity.INFO,
        status=Status.PASS,
        summary=(
            f"NVIDIA driver {shown} on {len(driver_values)} GPU(s) "
            "(reported, not matched against CVEs)"
        ),
        evidence=f"driver_version per GPU: {', '.join(driver_values)}",
    )


def _persistence_finding(values: list[str]) -> Finding:
    disabled = sum(1 for value in values if value.lower().startswith("disabled"))
    if disabled:
        return Finding(
            check_id="gpu-persistence-mode",
            severity=Severity.LOW,
            status=Status.FAIL,
            summary=f"persistence mode disabled on {disabled} of {len(values)} GPU(s)",
            evidence="without persistence the driver initialises and tears down per client, "
            "adding churn and inconsistent device state",
            remediation="enable persistence mode (nvidia-smi -pm 1) or run nvidia-persistenced",
        )
    return Finding(
        check_id="gpu-persistence-mode",
        severity=Severity.LOW,
        status=Status.PASS,
        summary=f"persistence mode enabled on all {len(values)} GPU(s)",
    )


def _mig_finding(values: list[str]) -> Finding:
    enabled = sum(1 for value in values if value.lower().startswith("enabled"))
    if enabled == len(values) and enabled:
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=f"MIG partitioning enabled on all {len(values)} GPU(s)",
        )
    if enabled:
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.LOW,
            status=Status.FAIL,
            summary=f"MIG partitioning enabled on only {enabled} of {len(values)} GPU(s)",
            evidence=(
                "a mix of partitioned and monolithic GPUs; containers on monolithic "
                "GPUs share the whole device"
            ),
            remediation="enable MIG on the remaining GPUs where the hardware and workloads allow",
        )
    if all(value.lower() == "n/a" for value in values):
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="MIG not reported by the driver (hardware may not support it)",
            evidence=f"mig.mode.current per GPU: {', '.join(values)}",
        )
    return Finding(
        check_id="gpu-mig-mode",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary="MIG partitioning is disabled; each GPU is one shared device",
        evidence=f"mig.mode.current per GPU: {', '.join(values)}",
        remediation=(
            "enable MIG to give workloads isolated GPU slices where the hardware supports it"
        ),
    )


def _gpu_processes_finding(view: HostView) -> Finding:
    result = view.run(
        ["nvidia-smi", "--query-compute-apps=pid,process_name", "--format=csv,noheader"]
    )
    if result is None or result.returncode != 0:
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="GPU compute processes could not be listed",
            evidence=result.stderr.strip() if result is not None else "nvidia-smi not found",
        )
    processes = _parse_compute_apps(view, result.stdout)
    current = view.current_user()
    evidence_parts: list[str] = []
    other_users: set[str] = set()
    for pid, name, owner in processes:
        evidence_parts.append(f"pid {pid} ({name}) as {owner}")
        if owner not in (current, "root", "unknown"):
            other_users.add(owner)
    if other_users:
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.MEDIUM,
            status=Status.FAIL,
            summary=(
                f"GPU processes owned by other users are visible: {', '.join(sorted(other_users))}"
            ),
            evidence="; ".join(evidence_parts),
            remediation=(
                "GPU memory is shared per device; co-tenants can interact with other "
                "workloads' contexts — separate tenants per GPU or MIG slice"
            ),
        )
    return Finding(
        check_id="gpu-process-isolation",
        severity=Severity.INFO,
        status=Status.PASS,
        summary="no GPU compute processes from other users",
        evidence="; ".join(evidence_parts) if evidence_parts else "no compute processes on any GPU",
    )


def _parse_compute_apps(view: HostView, stdout: str) -> list[tuple[str, str, str]]:
    """Return (pid, process_name, owner) rows for visible GPU compute apps."""
    processes: list[tuple[str, str, str]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        pid, _, name = line.partition(",")
        pid = pid.strip()
        if not pid.isdigit():
            logger.debug("skipping non-numeric compute app pid %r", pid)
            continue
        processes.append((pid, name.strip() or "?", _owner_of(view, pid)))
    return processes


def _owner_of(view: HostView, pid: str) -> str:
    result = view.run(["ps", "-o", "user=", "-p", pid])
    if result is not None and result.returncode == 0:
        lines = result.stdout.split()
        if lines:
            return lines[0]
    return "unknown"
