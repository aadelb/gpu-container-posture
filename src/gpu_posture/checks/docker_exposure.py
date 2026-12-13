"""Docker daemon exposure: group membership, socket, network listener, defaults."""

from __future__ import annotations

import json
import logging
import stat as stat_module
from typing import Any

from gpu_posture.checks.config import ConfigFileState, load_daemon_json
from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

_DOCKER_SOCKET_PATHS = ("/var/run/docker.sock", "/run/docker.sock")
_DOCKER_GROUP = "docker"

_ROOT_EQUIVALENT_NOTE = (
    "membership of the docker group is root-equivalent: it grants unrestricted "
    "access to the Docker API and to every host file via bind mounts"
)


def run_checks(view: HostView) -> list[Finding]:
    findings = [_docker_group_finding(view), _socket_finding(view)]
    daemon, state, reason = load_daemon_json(view)
    if daemon is not None or state is ConfigFileState.MISSING:
        security_options = _docker_security_options(view)
        findings.extend(_daemon_findings(daemon, reason, security_options))
    else:
        findings.append(_daemon_unavailable_finding(state, reason))
    return findings


def _daemon_findings(
    daemon: dict[str, Any] | None, reason: str, security_options: list[str] | None
) -> list[Finding]:
    return [
        _tcp_listener_finding(daemon, reason),
        _userns_finding(daemon, security_options),
        _rootless_finding(security_options),
        _no_new_privileges_finding(daemon, reason),
    ]


def _docker_group_finding(view: HostView) -> Finding:
    members = _docker_group_members(view)
    if members is None:
        return Finding(
            check_id="docker-group-members",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="docker group membership could not be determined",
            evidence="getent group docker unavailable and /etc/group not readable",
            remediation="re-run with root to enumerate docker group membership",
        )
    if members:
        user = view.current_user()
        including_you = " (including the current user)" if user in members else ""
        return Finding(
            check_id="docker-group-members",
            severity=Severity.MEDIUM,
            status=Status.FAIL,
            summary=(
                f"{len(members)} account(s) hold root-equivalent docker group "
                f"membership{including_you}"
            ),
            evidence=f"docker group members: {', '.join(members)} — {_ROOT_EQUIVALENT_NOTE}",
            remediation=(
                "remove routine accounts from the docker group and drive Docker "
                "through a restricted proxy where possible"
            ),
        )
    return Finding(
        check_id="docker-group-members",
        severity=Severity.MEDIUM,
        status=Status.PASS,
        summary="no accounts hold docker group membership",
    )


def _docker_group_members(view: HostView) -> list[str] | None:
    result = view.run(["getent", "group", _DOCKER_GROUP])
    if result is not None and result.returncode == 0:
        return _parse_group_line(result.stdout.strip())
    text = view.read_file("/etc/group")
    if text is not None:
        for line in text.splitlines():
            if line.startswith(f"{_DOCKER_GROUP}:"):
                return _parse_group_line(line.strip())
    if result is not None and result.returncode != 0:
        return []
    return None


def _parse_group_line(line: str) -> list[str]:
    fields = line.split(":")
    if len(fields) < 4:
        return []
    return [member for member in fields[3].split(",") if member]


def _socket_finding(view: HostView) -> Finding:
    for path in _DOCKER_SOCKET_PATHS:
        info = view.stat(path)
        if info is not None:
            break
    else:
        return Finding(
            check_id="docker-socket-permissions",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="no Docker socket found at /var/run/docker.sock",
            evidence="rootless daemon (socket under /run/user) or dockerd is not running",
        )
    perms = stat_module.S_IMODE(info.mode)
    if perms & 0o007:
        return Finding(
            check_id="docker-socket-permissions",
            severity=Severity.HIGH,
            status=Status.FAIL,
            summary=f"{path} is world-accessible",
            evidence=(
                f"mode {perms:04o} (world bits set); any local account can drive the Docker API"
            ),
            remediation=f"chmod 0660 {path} and keep it owned root:docker",
        )
    if info.uid != 0:
        return Finding(
            check_id="docker-socket-permissions",
            severity=Severity.HIGH,
            status=Status.FAIL,
            summary=f"{path} is owned by uid {info.uid} rather than root",
            evidence=f"mode {perms:04o}, uid {info.uid}, gid {info.gid}",
            remediation="keep the socket owned by root with the docker group for access control",
        )
    group_name = _group_name_of_gid(view, info.gid)
    return Finding(
        check_id="docker-socket-permissions",
        severity=Severity.HIGH,
        status=Status.PASS,
        summary=f"{path} permissions are scoped to {_socket_scope(perms, group_name, info.gid)}",
        evidence=(
            f"mode {perms:04o}, uid {info.uid}, gid {info.gid}"
            + (f" (group {group_name})" if group_name else "")
        ),
    )


def _socket_scope(perms: int, group_name: str | None, gid: int) -> str:
    if not perms & 0o070:
        return "root only"
    if group_name == _DOCKER_GROUP:
        return "root and the docker group"
    return f"root and group {group_name or gid}"


def _group_name_of_gid(view: HostView, gid: int) -> str | None:
    result = view.run(["getent", "group", str(gid)])
    if result is None or result.returncode != 0:
        return None
    name = result.stdout.split(":", 1)[0].strip()
    return name or None


def _tcp_listener_finding(daemon: dict[str, Any] | None, reason: str) -> Finding:
    if daemon is None:
        return Finding(
            check_id="docker-tcp-listener",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="no daemon.json to declare TCP listeners",
            evidence=f"daemon.json {reason}; on systemd hosts also check the dockerd unit for -H tcp://",
        )
    hosts_value = daemon.get("hosts")
    if hosts_value is None:
        hosts: list[str] = []
    elif isinstance(hosts_value, str):
        hosts = [hosts_value]
    elif isinstance(hosts_value, list):
        hosts = [str(host) for host in hosts_value]
    else:
        hosts = []
    tcp_hosts = [host for host in hosts if _is_tcp_host(host)]
    if not tcp_hosts:
        return Finding(
            check_id="docker-tcp-listener",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="no tcp:// listener configured in daemon.json",
            evidence=f"hosts: {', '.join(hosts) if hosts else 'unset (default unix socket)'}",
        )
    if daemon.get("tlsverify") is not True:
        return Finding(
            check_id="docker-tcp-listener",
            severity=Severity.HIGH,
            status=Status.FAIL,
            summary="Docker daemon listens on TCP without verified client certificates",
            evidence=(
                f"hosts: {', '.join(tcp_hosts)}; tlsverify is not enabled — an "
                "unauthenticated Docker API is a one-step host takeover"
            ),
            remediation=(
                "remove tcp:// hosts, or set tlsverify with a CA and per-client certificates"
            ),
        )
    return Finding(
        check_id="docker-tcp-listener",
        severity=Severity.LOW,
        status=Status.PASS,
        summary="Docker daemon TCP listener requires mutual TLS",
        evidence=f"hosts: {', '.join(tcp_hosts)}; tlsverify = true",
        remediation="keep the CA private and revoke client certificates when they rotate",
    )


def _is_tcp_host(host: str) -> bool:
    text = host.strip().lower()
    return text.startswith("tcp://") or ("//" not in text and ":" in text)


def _userns_finding(daemon: dict[str, Any] | None, security_options: list[str] | None) -> Finding:
    remap = daemon.get("userns-remap") if daemon is not None else None
    if remap:
        return Finding(
            check_id="docker-userns-remap",
            severity=Severity.LOW,
            status=Status.PASS,
            summary="containers run under user namespace remapping",
            evidence=f"userns-remap = {remap!r}",
        )
    if security_options is None:
        # userns can also come from dockerd flags (a systemd unit drop-in),
        # which only `docker info` reveals; an unprivileged run must report
        # unknown rather than fail on evidence it could not read.
        where = "daemon.json sets no userns-remap" if daemon is not None else "no daemon.json found"
        return Finding(
            check_id="docker-userns-remap",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="user namespace remapping could not be determined",
            evidence=(
                f"{where}; docker info is not readable without root or docker group membership"
            ),
            remediation="re-run with docker access to determine user namespace mode",
        )
    if any("userns" in opt for opt in security_options):
        return Finding(
            check_id="docker-userns-remap",
            severity=Severity.LOW,
            status=Status.PASS,
            summary="user namespace isolation reported by the daemon",
            evidence="docker info security options mention userns",
        )
    return Finding(
        check_id="docker-userns-remap",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary="containers run as root without user namespace remapping",
        evidence="no userns-remap in daemon.json and no userns in docker info security options",
        remediation='set "userns-remap": "default" in daemon.json where workloads tolerate it',
    )


def _rootless_finding(security_options: list[str] | None) -> Finding:
    if security_options is None:
        return Finding(
            check_id="docker-rootless",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="could not determine whether the daemon is rootless",
            evidence="docker info is not readable without root or docker group membership",
            remediation="re-run with docker access to determine rootless mode",
        )
    if any("rootless" in opt for opt in security_options):
        return Finding(
            check_id="docker-rootless",
            severity=Severity.INFO,
            status=Status.PASS,
            summary="rootless Docker daemon",
            evidence="docker info security options mention rootless",
        )
    return Finding(
        check_id="docker-rootless",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary="dockerd runs as root (not rootless)",
        evidence="docker info security options do not mention rootless",
        remediation="run rootless Docker where the GPU driver and toolkit support it",
    )


def _no_new_privileges_finding(daemon: dict[str, Any] | None, reason: str) -> Finding:
    value = daemon.get("no-new-privileges") if daemon is not None else None
    if value is True:
        return Finding(
            check_id="docker-no-new-privileges",
            severity=Severity.LOW,
            status=Status.PASS,
            summary="no-new-privileges is set as a daemon default",
            evidence='daemon.json sets "no-new-privileges": true',
        )
    where = "daemon.json sets no default" if daemon is not None else f"{reason}; no default set"
    return Finding(
        check_id="docker-no-new-privileges",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary="containers may gain privileges through setuid binaries",
        evidence=f"{where}; no-new-privileges blocks setuid/suid escalation inside containers",
        remediation=(
            "set no-new-privileges per container (--security-opt no-new-privileges) "
            "or as a daemon default where the engine supports it"
        ),
    )


def _docker_security_options(view: HostView) -> list[str] | None:
    result = view.run(["docker", "info", "--format", "{{json .SecurityOptions}}"])
    if result is None or result.returncode != 0:
        logger.debug("docker info unavailable: %s", result.stderr if result else "not found")
        return None
    try:
        parsed = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.debug("docker info returned unparseable security options: %r", result.stdout)
        return None
    if not isinstance(parsed, list):
        return None
    return [str(item) for item in parsed]


def _daemon_unavailable_finding(state: ConfigFileState, reason: str) -> Finding:
    if state is ConfigFileState.UNREADABLE:
        summary = "Docker daemon configuration is present but not readable"
        remediation = "re-run with permission to read /etc/docker/daemon.json (root)"
    else:
        summary = "Docker daemon configuration could not be parsed"
        remediation = "fix the JSON syntax and re-run"
    return Finding(
        check_id="docker-daemon-json",
        severity=Severity.LOW,
        status=Status.UNKNOWN,
        summary=summary,
        evidence=reason,
        remediation=remediation,
    )
