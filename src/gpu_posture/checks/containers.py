"""Running-container posture via `docker ps` + `docker inspect`."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from gpu_posture.checks.config import ConfigFileState, load_daemon_json
from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

# Whole directories whose bind-mount hands a container host-level control
# (kernel filesystems, device nodes, all of the host's configuration or
# runtime state). Individual file mounts such as /etc/localtime are the
# recommended narrow form and are not flagged.
_SENSITIVE_MOUNT_SOURCES = frozenset({"/", "/etc", "/run", "/var/run", "/proc", "/sys", "/dev"})

# CDI device name that hands a container every GPU on the host.
_CDI_ALL_DEVICE = "nvidia.com/gpu=all"


@dataclass(frozen=True, slots=True)
class ContainerFacts:
    name: str
    image: str
    user: str
    privileged: bool
    pid_mode: str
    ipc_mode: str
    network_mode: str
    capabilities: tuple[str, ...]
    mounts: tuple[tuple[str, str], ...]
    env: tuple[str, ...]
    runtime: str = ""
    device_request_counts: tuple[int | None, ...] = ()
    device_request_ids: tuple[tuple[str, ...], ...] = ()
    cdi_devices: tuple[str, ...] = ()
    # Whether the container actually reaches the NVIDIA runtime/hooks (an
    # explicit runtime, any --gpus device request, a CDI device, or an nvidia
    # daemon default-runtime the container did not override with --runtime).
    # Image-baked NVIDIA_* env alone does nothing without this wiring.
    nvidia_wired: bool = False


DetailFn = Callable[[ContainerFacts], str | None]


def run_checks(view: HostView) -> list[Finding]:
    facts, problem = _inspect_running(view)
    if facts is None:
        return [
            Finding(
                check_id="containers-readable",
                severity=Severity.LOW,
                status=Status.UNKNOWN,
                summary=(
                    "running-container checks skipped: Docker is not readable from this account"
                ),
                evidence=problem,
                remediation="re-run as root or with docker group membership",
            )
        ]
    if not facts:
        return [
            Finding(
                check_id="containers-running",
                severity=Severity.INFO,
                status=Status.PASS,
                summary="no running containers",
            )
        ]
    return [
        _aggregate(facts, check_id, severity, label, detail_fn, remediation)
        for check_id, severity, label, detail_fn, remediation in _CHECK_SPECS
    ]


def _inspect_running(view: HostView) -> tuple[list[ContainerFacts] | None, str]:
    ps = view.run(["docker", "ps", "-q"])
    if ps is None:
        return None, "docker CLI not available"
    if ps.returncode != 0:
        return None, ps.stderr.strip() or f"docker ps exited {ps.returncode}"
    ids = ps.stdout.split()
    if not ids:
        return [], ""
    nvidia_default_runtime = _daemon_default_runtime_is_nvidia(view)
    facts: list[ContainerFacts] = []
    for container_id in ids:
        record = view.run(["docker", "inspect", container_id])
        if record is None or record.returncode != 0:
            logger.warning("docker inspect failed for %s", container_id)
            continue
        extracted = _extract_facts(record.stdout, container_id, nvidia_default_runtime)
        if extracted is None:
            continue
        facts.append(extracted)
    if not facts:
        return None, "docker inspect returned no parseable records"
    return facts, ""


def _daemon_default_runtime_is_nvidia(view: HostView) -> bool:
    daemon, state, _reason = load_daemon_json(view)
    if daemon is None or state is not ConfigFileState.OK:
        return False
    runtime = daemon.get("default-runtime")
    return isinstance(runtime, str) and "nvidia" in runtime


def _extract_facts(
    stdout: str, fallback_id: str, nvidia_default_runtime: bool
) -> ContainerFacts | None:
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        logger.warning("unparseable docker inspect output for %s", fallback_id)
        return None
    if not isinstance(parsed, list) or not parsed:
        logger.warning("docker inspect returned no records for %s", fallback_id)
        return None
    obj = parsed[0]
    if not isinstance(obj, dict):
        logger.warning("docker inspect record for %s is not an object", fallback_id)
        return None
    config = _dict_of(obj, "Config")
    host_config = _dict_of(obj, "HostConfig")
    mounts_value = obj.get("Mounts")
    mount_list = mounts_value if isinstance(mounts_value, list) else []
    mount_pairs = (
        (str(m.get("Source", "")), str(m.get("Destination", "")))
        for m in mount_list
        if isinstance(m, dict)
    )
    env_value = config.get("Env")
    env = tuple(str(e) for e in env_value) if isinstance(env_value, list) else ()
    caps_value = host_config.get("CapAdd")
    caps = tuple(str(c) for c in caps_value) if isinstance(caps_value, list) else ()
    requests_value = host_config.get("DeviceRequests")
    requests = (
        [r for r in requests_value if isinstance(r, dict)]
        if isinstance(requests_value, list)
        else []
    )
    device_request_counts = tuple(
        r.get("Count") if isinstance(r.get("Count"), int) else None for r in requests
    )
    device_request_ids = tuple(_device_ids_of(request) for request in requests)
    host_cdi_value = host_config.get("DeviceIDs")
    cdi_devices = (
        tuple(str(device) for device in host_cdi_value) if isinstance(host_cdi_value, list) else ()
    )
    runtime = str(host_config.get("Runtime") or "")
    # A daemon-level nvidia default-runtime only routes through the NVIDIA
    # hooks containers that did not pick a runtime of their own; an explicit
    # --runtime runc stays plain runc.
    nvidia_wired = (
        "nvidia" in runtime
        or bool(device_request_counts)
        or bool(cdi_devices)
        or (nvidia_default_runtime and not runtime)
    )
    return ContainerFacts(
        name=str(obj.get("Name") or fallback_id).lstrip("/"),
        image=str(config.get("Image") or "?"),
        user=str(config.get("User") or ""),
        privileged=host_config.get("Privileged") is True,
        pid_mode=str(host_config.get("PidMode") or ""),
        ipc_mode=str(host_config.get("IpcMode") or ""),
        network_mode=str(host_config.get("NetworkMode") or ""),
        capabilities=caps,
        mounts=tuple(mount_pairs),
        env=env,
        runtime=runtime,
        device_request_counts=device_request_counts,
        device_request_ids=device_request_ids,
        cdi_devices=cdi_devices,
        nvidia_wired=nvidia_wired,
    )


def _device_ids_of(request: dict[str, Any]) -> tuple[str, ...]:
    value = request.get("DeviceIDs")
    if not isinstance(value, list):
        return ()
    return tuple(str(device) for device in value)


def _dict_of(obj: dict[str, Any], key: str) -> dict[str, Any]:
    section = obj.get(key)
    return section if isinstance(section, dict) else {}


def _aggregate(
    facts: list[ContainerFacts],
    check_id: str,
    severity: Severity,
    label: str,
    detail_fn: DetailFn,
    remediation: str,
) -> Finding:
    offenders = [(f.name, detail) for f in facts if (detail := detail_fn(f)) is not None]
    if offenders:
        evidence = "; ".join(f"{name} ({detail})" for name, detail in offenders)
        return Finding(
            check_id=check_id,
            severity=severity,
            status=Status.FAIL,
            summary=f"{len(offenders)} of {len(facts)} running container(s) {label}",
            evidence=evidence,
            remediation=remediation,
        )
    return Finding(
        check_id=check_id,
        severity=severity,
        status=Status.PASS,
        summary=f"none of the {len(facts)} running container(s) {label}",
    )


def _privileged_detail(facts: ContainerFacts) -> str | None:
    return "full device and kernel access via --privileged" if facts.privileged else None


def _host_ns_detail(facts: ContainerFacts) -> str | None:
    reasons = []
    if facts.pid_mode == "host":
        reasons.append("host PID namespace")
    if facts.ipc_mode == "host":
        reasons.append("host IPC namespace")
    if facts.network_mode == "host":
        reasons.append("host network namespace")
    return ", ".join(reasons) if reasons else None


def _sock_mount_detail(facts: ContainerFacts) -> str | None:
    for source, destination in facts.mounts:
        if source in ("/var/run/docker.sock", "/run/docker.sock") or destination.endswith(
            "/docker.sock"
        ):
            return f"{source} -> {destination}"
    return None


def _host_mount_detail(facts: ContainerFacts) -> str | None:
    for source, destination in facts.mounts:
        normalized = source if source == "/" else source.rstrip("/")
        if normalized in _SENSITIVE_MOUNT_SOURCES:
            return f"{source} -> {destination}"
    return None


def _sysadmin_detail(facts: ContainerFacts) -> str | None:
    for cap in facts.capabilities:
        normalized = cap.upper()
        if normalized.startswith("CAP_"):
            normalized = normalized[4:]
        if normalized in ("SYS_ADMIN", "ALL"):
            return f"CapAdd includes {cap}"
    return None


def _effective_env(facts: ContainerFacts, key: str) -> str | None:
    """Last occurrence wins: the engine appends overrides after image env."""
    value: str | None = None
    for entry in facts.env:
        name, sep, text = entry.partition("=")
        if sep and name == key:
            value = text
    return value


def _all_gpus_detail(facts: ContainerFacts) -> str | None:
    if any(count == -1 for count in facts.device_request_counts):
        return "requests every GPU (--gpus all; DeviceRequests count -1)"
    if (
        any(_CDI_ALL_DEVICE in ids for ids in facts.device_request_ids)
        or _CDI_ALL_DEVICE in facts.cdi_devices
    ):
        return f'requests every GPU (CDI device "{_CDI_ALL_DEVICE}")'
    if any("all" in ids for ids in facts.device_request_ids):
        return "requests every GPU (--gpus 'device=all' in DeviceRequests)"
    # An explicit device pin (--gpus with a device list or a count, or CDI
    # device names) makes the engine derive NVIDIA_VISIBLE_DEVICES from the
    # request when the container starts, so an image-baked "all" never takes
    # effect: the remediation's own pinned forms must not be flagged.
    pinned = any(
        device_ids or (count is not None and count >= 1)
        for count, device_ids in zip(
            facts.device_request_counts, facts.device_request_ids, strict=True
        )
    ) or any(device != _CDI_ALL_DEVICE for device in facts.cdi_devices)
    if (
        _effective_env(facts, "NVIDIA_VISIBLE_DEVICES") == "all"
        and facts.nvidia_wired
        and not pinned
    ):
        return f"NVIDIA_VISIBLE_DEVICES=all on image {facts.image}"
    return None


def _unpinned_detail(facts: ContainerFacts) -> str | None:
    image = facts.image
    if "@sha256:" in image or "@" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last or last.endswith(":latest"):
        return f"image {image!r} has a floating tag and no digest"
    return f"image {image!r} has a mutable tag but no digest"


def _resolves_to_uid0(user: str) -> bool:
    """docker accepts user specs like 'root', '0', '0:1000', 'root:wheel'."""
    uid = user.split(":", 1)[0].strip()
    return uid in ("", "root", "0")


def _root_user_detail(facts: ContainerFacts) -> str | None:
    if _resolves_to_uid0(facts.user):
        return f"User {facts.user!r} resolves to uid 0"
    return None


CheckSpec = tuple[str, Severity, str, DetailFn, str]

_CHECK_SPECS: tuple[CheckSpec, ...] = (
    (
        "container-privileged",
        Severity.HIGH,
        "run in privileged mode",
        _privileged_detail,
        "drop --privileged and grant only the capabilities and device access actually needed",
    ),
    (
        "container-host-namespaces",
        Severity.HIGH,
        "share host namespaces",
        _host_ns_detail,
        "remove pid:host, ipc:host and network_mode: host unless the workload demands them",
    ),
    (
        "container-docker-socket-mount",
        Severity.HIGH,
        "mount the Docker socket",
        _sock_mount_detail,
        "do not bind-mount docker.sock into containers; it is root-equivalent",
    ),
    (
        "container-host-etc-mounts",
        Severity.HIGH,
        "mount sensitive host directories",
        _host_mount_detail,
        "bind-mount only the specific files a container needs, never whole "
        "directories such as /, /etc, /proc, /sys, /dev or /run",
    ),
    (
        "container-sysadmin-capability",
        Severity.HIGH,
        "add the SYS_ADMIN capability",
        _sysadmin_detail,
        "remove SYS_ADMIN (and ALL) from CapAdd; SYS_ADMIN enables mount, "
        "namespace and ptrace operations",
    ),
    (
        "container-all-gpus",
        Severity.MEDIUM,
        "request every GPU (--gpus all, CDI all, or NVIDIA_VISIBLE_DEVICES=all)",
        _all_gpus_detail,
        "pin the devices the workload needs: --gpus with a device list, CDI "
        "device names, or a pinned NVIDIA_VISIBLE_DEVICES",
    ),
    (
        "container-image-pinning",
        Severity.LOW,
        "run from unpinned images",
        _unpinned_detail,
        "reference images by digest (@sha256:...) so runtime pulls cannot drift",
    ),
    (
        "container-root-user",
        Severity.MEDIUM,
        "run as root",
        _root_user_detail,
        "set a non-root User in the image or --user on docker run",
    ),
)
