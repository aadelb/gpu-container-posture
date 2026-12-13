"""Runtime configuration review: toolkit config.toml, CDI specs, daemon.json."""

from __future__ import annotations

import json
import logging
import tomllib
from typing import Any

from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

TOOLKIT_CONFIG_PATH = "/etc/nvidia-container-runtime/config.toml"
DOCKER_DAEMON_JSON_PATH = "/etc/docker/daemon.json"
CDI_SPEC_DIRS = ("/etc/cdi", "/var/run/cdi")
CDI_SPEC_SUFFIXES = (".yaml", ".yml", ".json")

# ldconfig values the toolkit itself ships; anything else is worth a review.
KNOWN_LDCONFIG_PATHS = frozenset(
    {"/sbin/ldconfig", "@/sbin/ldconfig", "/sbin/ldconfig.real", "@/sbin/ldconfig.real"}
)


def load_toolkit_config(view: HostView) -> tuple[dict[str, Any] | None, str]:
    text = view.read_file(TOOLKIT_CONFIG_PATH)
    if text is None:
        return None, f"{TOOLKIT_CONFIG_PATH} not present or not readable"
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return None, f"{TOOLKIT_CONFIG_PATH} is unparseable: {exc}"
    return parsed, "ok"


def load_daemon_json(view: HostView) -> tuple[dict[str, Any] | None, str]:
    """Parse /etc/docker/daemon.json; shared with the exposure check group."""
    text = view.read_file(DOCKER_DAEMON_JSON_PATH)
    if text is None:
        return None, f"{DOCKER_DAEMON_JSON_PATH} not present or not readable"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"{DOCKER_DAEMON_JSON_PATH} is unparseable: {exc}"
    if not isinstance(parsed, dict):
        return None, f"{DOCKER_DAEMON_JSON_PATH} is not a JSON object"
    return parsed, "ok"


def run_checks(view: HostView) -> list[Finding]:
    findings: list[Finding] = []
    config, reason = load_toolkit_config(view)
    if config is None:
        findings.append(_config_unavailable(reason))
    else:
        findings.extend(_toolkit_setting_findings(config))
    findings.append(_cdi_finding(view))
    findings.extend(_default_runtime_findings(view))
    return findings


def _config_unavailable(reason: str) -> Finding:
    if "unparseable" in reason:
        return Finding(
            check_id="toolkit-config",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="Toolkit configuration could not be parsed",
            evidence=reason,
            remediation="fix the TOML syntax and re-run",
        )
    return Finding(
        check_id="toolkit-config",
        severity=Severity.LOW,
        status=Status.UNKNOWN,
        summary="Toolkit configuration not found; built-in defaults apply",
        evidence=reason,
        remediation=(
            "install the toolkit config with `nvidia-ctk runtime configure "
            "--runtime=docker` to review it"
        ),
    )


def _toolkit_setting_findings(config: dict[str, Any]) -> list[Finding]:
    cli_section = config.get("nvidia-container-cli")
    cli = cli_section if isinstance(cli_section, dict) else {}
    features_section = config.get("features")
    features = features_section if isinstance(features_section, dict) else {}
    return [
        _no_cgroups(cli),
        _cuda_compat_libs(features),
        _ldconfig_path(cli),
    ]


def _no_cgroups(cli: dict[str, Any]) -> Finding:
    value = cli.get("no-cgroups")
    if value is True:
        return Finding(
            check_id="toolkit-no-cgroups",
            severity=Severity.MEDIUM,
            status=Status.FAIL,
            summary="device cgroup isolation is disabled (no-cgroups = true)",
            evidence=(
                "libnvidia-container injects every GPU and device node into each "
                "container that requests any device, ignoring the device cgroup scope"
            ),
            remediation=(
                "set no-cgroups = false under [nvidia-container-cli] so device "
                "isolation is enforced"
            ),
        )
    return Finding(
        check_id="toolkit-no-cgroups",
        severity=Severity.MEDIUM,
        status=Status.PASS,
        summary="device cgroup isolation is not disabled",
        evidence=f"no-cgroups = {value!r} (unset means false)",
    )


def _cuda_compat_libs(features: dict[str, Any]) -> Finding:
    value = features.get("allow-cuda-compat-libs-from-container")
    if value is True:
        return Finding(
            check_id="toolkit-cuda-compat-libs",
            severity=Severity.MEDIUM,
            status=Status.FAIL,
            summary="containers may mount CUDA compatibility libraries onto the host",
            evidence="features.allow-cuda-compat-libs-from-container = true",
            remediation=(
                "set allow-cuda-compat-libs-from-container = false unless the fleet "
                "explicitly relies on forward compatibility, and prefer CDI mode"
            ),
        )
    return Finding(
        check_id="toolkit-cuda-compat-libs",
        severity=Severity.MEDIUM,
        status=Status.PASS,
        summary="CUDA compatibility libraries from containers are rejected",
        evidence=f"allow-cuda-compat-libs-from-container = {value!r} (unset means false)",
    )


def _ldconfig_path(cli: dict[str, Any]) -> Finding:
    value = cli.get("ldconfig")
    if value is None:
        return Finding(
            check_id="toolkit-ldconfig-path",
            severity=Severity.LOW,
            status=Status.PASS,
            summary="ldconfig uses the toolkit default",
            evidence="ldconfig key unset; the toolkit resolves the host ldconfig itself",
        )
    text = str(value)
    if text in KNOWN_LDCONFIG_PATHS:
        return Finding(
            check_id="toolkit-ldconfig-path",
            severity=Severity.LOW,
            status=Status.PASS,
            summary="ldconfig points at a known stock host path",
            evidence=f"ldconfig = {text!r}",
        )
    return Finding(
        check_id="toolkit-ldconfig-path",
        severity=Severity.LOW,
        status=Status.FAIL,
        summary="ldconfig points at a non-default path; verify it is host-controlled",
        evidence=f"ldconfig = {text!r}",
        remediation=(
            "confirm the path is a host rootfs binary (a leading @ means: resolve "
            "inside the container rootfs); writable or container-supplied paths let "
            "a compromised container influence host library loading"
        ),
    )


def _cdi_finding(view: HostView) -> Finding:
    specs: list[str] = []
    for directory in CDI_SPEC_DIRS:
        entries = view.list_dir(directory)
        if entries is None:
            continue
        specs.extend(f"{directory}/{name}" for name in entries if name.endswith(CDI_SPEC_SUFFIXES))
    if specs:
        return Finding(
            check_id="cdi-specs",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=f"{len(specs)} CDI spec file(s) present",
            evidence=", ".join(specs),
            remediation="",
        )
    return Finding(
        check_id="cdi-specs",
        severity=Severity.INFO,
        status=Status.PASS,
        summary="no CDI specs found under /etc/cdi or /var/run/cdi",
        evidence="the toolkit runs in legacy device-injection mode rather than CDI",
        remediation=(
            "prefer CDI specs (nvidia-ctk cdi generate) for narrower, nameable device access"
        ),
    )


def _default_runtime_findings(view: HostView) -> list[Finding]:
    daemon, reason = load_daemon_json(view)
    if daemon is None:
        return [_daemon_json_absent_finding(reason)]
    runtime = daemon.get("default-runtime")
    if isinstance(runtime, str) and "nvidia" in runtime:
        return [_nvidia_default_runtime_finding(runtime)]
    shown = runtime if runtime is not None else "runc (default)"
    return [
        Finding(
            check_id="docker-default-runtime",
            severity=Severity.INFO,
            status=Status.PASS,
            summary=f"default runtime is {shown}",
            evidence="the NVIDIA runtime must be requested explicitly per container",
        )
    ]


def _daemon_json_absent_finding(reason: str) -> Finding:
    if "unparseable" in reason:
        return Finding(
            check_id="docker-default-runtime",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary="Docker daemon configuration could not be parsed",
            evidence=reason,
            remediation="fix the JSON syntax and re-run",
        )
    return Finding(
        check_id="docker-default-runtime",
        severity=Severity.INFO,
        status=Status.PASS,
        summary="no /etc/docker/daemon.json; Docker defaults apply",
        evidence="default runtime is runc; the NVIDIA runtime must be requested explicitly",
    )


def _nvidia_default_runtime_finding(runtime: str) -> Finding:
    return Finding(
        check_id="docker-default-runtime",
        severity=Severity.MEDIUM,
        status=Status.FAIL,
        summary=f"default container runtime is {runtime!r}",
        evidence=(
            "every container is created through the NVIDIA runtime and its "
            "injection hooks, even workloads that need no GPU"
        ),
        remediation=(
            "keep runc as default-runtime and opt in per service "
            "(docker run --runtime nvidia, or runtime: nvidia in compose)"
        ),
    )
