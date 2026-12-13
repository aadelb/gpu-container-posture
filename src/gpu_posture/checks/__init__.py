"""Posture check groups and the entry point that runs them all."""

from __future__ import annotations

from collections.abc import Callable

from gpu_posture.checks import config, containers, docker_exposure, gpu, toolkit
from gpu_posture.models import Finding
from gpu_posture.probes import HostView

CheckGroup = Callable[[HostView], list[Finding]]

CHECK_GROUPS: tuple[CheckGroup, ...] = (
    toolkit.run_checks,
    config.run_checks,
    docker_exposure.run_checks,
    containers.run_checks,
    gpu.run_checks,
)

__all__ = ["CHECK_GROUPS", "CheckGroup", "run_all_checks"]


def run_all_checks(view: HostView, groups: tuple[CheckGroup, ...] = CHECK_GROUPS) -> list[Finding]:
    """Run every check group against one host view, preserving group order."""
    findings: list[Finding] = []
    for group in groups:
        findings.extend(group(view))
    return findings
