"""NVIDIA Container Toolkit version detection and advisory comparison."""

from __future__ import annotations

import logging

from packaging.version import Version

from gpu_posture.advisories import Advisory, extract_version, load_advisories
from gpu_posture.models import Finding, Severity, Status
from gpu_posture.probes import HostView

logger = logging.getLogger(__name__)

COMPONENT = "nvidia-container-toolkit"

# Probes tried in order; the first that yields a version wins. The CLI probes
# execute the installed binaries; the package queries name the
# nvidia-container-toolkit package itself. nvidia-container-cli comes from the
# separate libnvidia-container-tools package and is only a last resort: its
# releases are version-locked to the toolkit from the same repository, but it
# is not the package the advisories are filed against.
_VERSION_PROBES: tuple[tuple[list[str], str], ...] = (
    (["nvidia-ctk", "--version"], "nvidia-ctk --version"),
    (
        ["dpkg-query", "-W", "-f", "${Version}", COMPONENT],
        "dpkg-query " + COMPONENT,
    ),
    (["rpm", "-q", "--qf", "%{VERSION}", COMPONENT], "rpm -q " + COMPONENT),
    (["nvidia-container-cli", "--version"], "nvidia-container-cli --version"),
)

_NOT_DETECTED = (
    "no nvidia-ctk or nvidia-container-cli on PATH, and dpkg/rpm package "
    "queries returned nothing; the toolkit may simply not be installed"
)


def _plural(noun: str, count: int) -> str:
    if count == 1:
        return noun
    if noun.endswith("y"):
        return noun[:-1] + "ies"
    return noun + "s"


def detect_toolkit_version(view: HostView) -> tuple[Version | None, str]:
    for argv, source in _VERSION_PROBES:
        result = view.run(argv)
        if result is None or result.returncode != 0:
            continue
        version = extract_version(result.stdout)
        if version is not None:
            logger.debug("toolkit version %s detected via %s", version, source)
            return version, source
        logger.debug("%s answered but no version was parsed from %r", source, result.stdout)
    return None, ""


def run_checks(view: HostView, advisories: list[Advisory] | None = None) -> list[Finding]:
    bundled = advisories if advisories is not None else load_advisories()
    version, source = detect_toolkit_version(view)
    if version is None:
        return [
            Finding(
                check_id="toolkit-version",
                severity=Severity.LOW,
                status=Status.UNKNOWN,
                summary="NVIDIA Container Toolkit version could not be determined",
                evidence=_NOT_DETECTED,
                remediation=(
                    "confirm the toolkit is installed: nvidia-ctk or "
                    "nvidia-container-cli on PATH, or an nvidia-container-toolkit "
                    "package known to dpkg or rpm"
                ),
            )
        ]
    return [_evaluate(version, source, bundled)]


def _is_affected(version: Version, advisory: Advisory) -> bool:
    """PEP 440 comparison: pre-releases of the fix sort below it, and
    explicitly listed later-branch candidates count as affected too."""
    return version < advisory.fixed_version or version in advisory.also_affected


def _evaluate(version: Version, source: str, advisories: list[Advisory]) -> Finding:
    component = [a for a in advisories if a.component == COMPONENT]
    if not component:
        return Finding(
            check_id="toolkit-version",
            severity=Severity.LOW,
            status=Status.UNKNOWN,
            summary=(
                f"{COMPONENT} {version} detected, but no advisories are loaded "
                "to compare it against"
            ),
            evidence=f"version {version} via {source}; no advisories loaded",
        )
    affected = [a for a in component if _is_affected(version, a)]
    if affected:
        detail = "; ".join(
            f"{a.advisory_id} ({a.title}; fixed in {a.fixed_version}, affected {a.affected})"
            for a in affected
        )
        newest_fix = max(a.fixed_version for a in affected)
        return Finding(
            check_id="toolkit-version",
            severity=max(a.severity for a in affected),
            status=Status.FAIL,
            summary=(
                f"{COMPONENT} {version} is affected by {len(affected)} bundled "
                f"{_plural('advisory', len(affected))}"
            ),
            evidence=f"{detail} [version {version} via {source}]",
            remediation=(
                f"upgrade {COMPONENT} to {newest_fix} or later and restart the "
                "running GPU containers so they pick up the fixed binaries"
            ),
        )
    newest_fix = max(a.fixed_version for a in component)
    return Finding(
        check_id="toolkit-version",
        severity=Severity.HIGH,
        status=Status.PASS,
        summary=f"{COMPONENT} {version} is at or above every bundled advisory threshold",
        evidence=f"version {version} via {source}; newest bundled fix is {newest_fix}",
    )
