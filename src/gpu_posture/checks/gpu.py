"""GPU host posture: driver, persistence, MIG and process isolation (report-heavy)."""

from __future__ import annotations

import logging

from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

# nvidia-smi prints unsupported fields as "N/A", "[N/A]" or "[Not Supported]"
# (brackets included) depending on driver version and field.
_NOT_REPORTED_VALUES = frozenset({"n/a", "na", "not applicable", "not supported"})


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


def _normalize(value: str) -> str:
    """Lower-case and strip the brackets nvidia-smi wraps around N/A fields."""
    return value.strip().strip("[]").strip().lower()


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
    normalized = [_normalize(value) for value in values]
    not_reported = sum(1 for value in normalized if value in _NOT_REPORTED_VALUES)
    disabled = sum(1 for value in normalized if value.startswith("disabled"))
    enabled = len(normalized) - disabled - not_reported
    if disabled:
        return Finding(
            check_id="gpu-persistence-mode",
            severity=Severity.LOW,
            status=Status.FAIL,
            summary=f"persistence mode disabled on {disabled} of {len(normalized)} GPU(s)",
            evidence="without persistence the driver initialises and tears down per client, "
            "adding churn and inconsistent device state",
            remediation="enable persistence mode (nvidia-smi -pm 1) or run nvidia-persistenced",
        )
    if enabled == len(normalized) and enabled:
        return Finding(
            check_id="gpu-persistence-mode",
            severity=Severity.LOW,
            status=Status.PASS,
            summary=f"persistence mode enabled on all {enabled} GPU(s)",
        )
    return Finding(
        check_id="gpu-persistence-mode",
        severity=Severity.INFO,
        status=Status.PASS,
        summary="persistence mode not reported by the driver (N/A or Not Supported)",
        evidence=f"persistence_mode per GPU: {', '.join(values)}",
    )


def _mig_finding(values: list[str]) -> Finding:
    normalized = [_normalize(value) for value in values]
    total = len(normalized)
    enabled = sum(1 for value in normalized if value.startswith("enabled"))
    not_reported = sum(1 for value in normalized if value in _NOT_REPORTED_VALUES)
    disabled = total - enabled - not_reported
    if enabled == total and enabled:
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=f"MIG partitioning enabled on all {total} GPU(s)",
        )
    if not_reported == total:
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="MIG not reported by the driver (hardware may not support it)",
            evidence=f"mig.mode.current per GPU: {', '.join(values)}",
        )
    if enabled:
        return Finding(
            check_id="gpu-mig-mode",
            severity=Severity.LOW,
            status=Status.FAIL,
            summary=f"MIG partitioning enabled on only {enabled} of {total} GPU(s)",
            evidence=(
                "a mix of partitioned and monolithic GPUs; containers on monolithic "
                "GPUs share the whole device"
            ),
            remediation="enable MIG on the remaining GPUs where the hardware and workloads allow",
        )
    summary = (
        "MIG partitioning is disabled; each GPU is one shared device"
        if disabled == total
        else f"MIG partitioning is disabled on {disabled} of {total} GPU(s)"
    )
    return Finding(
        check_id="gpu-mig-mode",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary=summary,
        evidence=f"mig.mode.current per GPU: {', '.join(values)}",
        remediation=(
            "enable MIG to give workloads isolated GPU slices where the hardware supports it"
        ),
    )


def _gpu_processes_finding(view: HostView) -> Finding:
    result = view.run(
        [
            "nvidia-smi",
            "--query-compute-apps=gpu_uuid,pid,process_name",
            "--format=csv,noheader",
        ]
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
    evidence_parts = [
        f"gpu {uuid} pid {pid} ({name}) as {owner}" for uuid, pid, name, owner in processes
    ]
    evidence = "; ".join(evidence_parts)
    # Sharing is judged per GPU device (grouped by gpu_uuid), not host-wide:
    # tenants pinned to separate GPUs are this check's own remediation and
    # must pass; two distinct non-root accounts on one device is the finding.
    # root-owned processes cannot be attributed to a container and hidepid
    # can make owners unreadable.
    owners_by_gpu: dict[str, set[str]] = {}
    for uuid, _, _, owner in processes:
        owners_by_gpu.setdefault(uuid, set()).add(owner)
    shared_gpus = sorted(
        uuid for uuid, owners in owners_by_gpu.items() if len(owners - {"root", "unknown"}) > 1
    )
    if shared_gpus:
        shared_tenants = sorted(
            {owner for uuid in shared_gpus for owner in owners_by_gpu[uuid] - {"root", "unknown"}}
        )
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.MEDIUM,
            status=Status.FAIL,
            summary=(
                "GPU compute processes from multiple accounts share one device: "
                f"{', '.join(shared_tenants)}"
            ),
            evidence=evidence,
            remediation=(
                "GPU memory is shared per device; co-tenants can interact with other "
                "workloads' contexts — separate tenants per GPU or MIG slice"
            ),
        )
    if any("unknown" in owners for owners in owners_by_gpu.values()):
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="GPU compute process ownership could not be fully determined",
            evidence=f"{evidence}; some process owners are hidden (hidepid) or already exited",
            remediation="re-run as root, or relax hidepid on /proc, to attribute GPU processes",
        )
    tenants = sorted(
        {owner for owners in owners_by_gpu.values() for owner in owners} - {"root", "unknown"}
    )
    root_gpus = sorted(uuid for uuid, owners in owners_by_gpu.items() if "root" in owners)
    if tenants:
        summary = "GPU compute processes belong to a single non-root account per device"
        if root_gpus:
            summary += (
                f"; root-owned processes also run on {len(root_gpus)} of the device(s) "
                "and cannot be attributed per workload"
            )
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=summary,
            evidence=evidence,
        )
    if owners_by_gpu:
        return Finding(
            check_id="gpu-process-isolation",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=(
                "GPU compute processes all run as root; per-workload attribution is not possible"
            ),
            evidence=evidence,
        )
    return Finding(
        check_id="gpu-process-isolation",
        severity=Severity.INFO,
        status=Status.PASS,
        summary="no compute processes on any GPU",
        evidence=evidence,
    )


def _parse_compute_apps(view: HostView, stdout: str) -> list[tuple[str, str, str, str]]:
    """Return (gpu_uuid, pid, process_name, owner) rows for visible compute apps."""
    processes: list[tuple[str, str, str, str]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        uuid, _, rest = line.partition(",")
        pid, _, name = rest.partition(",")
        pid = pid.strip()
        if not pid.isdigit():
            logger.debug("skipping non-numeric compute app pid %r", pid)
            continue
        processes.append((uuid.strip(), pid, name.strip() or "?", _owner_of(view, pid)))
    return processes


def _owner_of(view: HostView, pid: str) -> str:
    # An explicit column width keeps procps from truncating long usernames
    # to 7 chars plus "+" (tenant-alpha and tenant-beta must stay distinct).
    result = view.run(["ps", "-o", "user:64=", "-p", pid])
    if result is not None and result.returncode == 0:
        lines = result.stdout.split()
        if lines:
            return lines[0]
    return "unknown"
