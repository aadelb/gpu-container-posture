"""Running-container posture via `docker ps` + `docker inspect`."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

_ROOT_USERS = frozenset({"", "root", "0", "root:root", "0:0"})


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
    facts: list[ContainerFacts] = []
    for container_id in ids:
        record = view.run(["docker", "inspect", container_id])
        if record is None or record.returncode != 0:
            logger.warning("docker inspect failed for %s", container_id)
            continue
        facts.append(_extract_facts(record.stdout, container_id))
    if not facts and ids:
        return None, "docker inspect returned no parseable records"
    return facts, ""


def _extract_facts(stdout: str, fallback_id: str) -> ContainerFacts:
    try:
        parsed = json.loads(stdout)
        obj = parsed[0] if isinstance(parsed, list) and parsed else {}
    except json.JSONDecodeError:
        logger.warning("unparseable docker inspect output for %s", fallback_id)
        obj = {}
    if not isinstance(obj, dict):
        obj = {}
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
    )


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
        if source == "/":
            return f"host root / -> {destination}"
        if source == "/etc" or source.startswith("/etc/"):
            return f"{source} -> {destination}"
    return None


def _sysadmin_detail(facts: ContainerFacts) -> str | None:
    if any(cap.upper() == "SYS_ADMIN" for cap in facts.capabilities):
        return "CapAdd includes SYS_ADMIN"
    return None


def _all_gpus_detail(facts: ContainerFacts) -> str | None:
    if "NVIDIA_VISIBLE_DEVICES=all" in facts.env:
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


def _root_user_detail(facts: ContainerFacts) -> str | None:
    if facts.user in _ROOT_USERS:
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
        "mount host root or /etc",
        _host_mount_detail,
        "bind-mount only the specific files a container needs, never / or /etc",
    ),
    (
        "container-sysadmin-capability",
        Severity.HIGH,
        "add the SYS_ADMIN capability",
        _sysadmin_detail,
        "remove SYS_ADMIN from CapAdd; it enables mount, namespace and ptrace operations",
    ),
    (
        "container-all-gpus",
        Severity.MEDIUM,
        "request every GPU (NVIDIA_VISIBLE_DEVICES=all)",
        _all_gpus_detail,
        "pin NVIDIA_VISIBLE_DEVICES to the devices the workload needs, or use CDI device names",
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
