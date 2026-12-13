"""Bundled advisory data and version comparison helpers."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from importlib.resources import files
from typing import Any

import yaml
from packaging.version import InvalidVersion, Version

from gpu_posture.models import Severity

logger = logging.getLogger(__name__)

ADVISORY_RESOURCE = "advisories.yaml"

# A dotted release, optionally followed by a pre-release suffix ("1.17.8-rc.1",
# Debian-style "1.17.8~rc.1") and a distribution revision ("-1", "-0ubuntu1").
# The revision is packaging metadata and is dropped; the pre-release is kept so
# "1.17.8-rc.1" compares as an earlier version than "1.17.8" (PEP 440).
_VERSION_RE = re.compile(
    r"(?P<release>\d+(?:\.\d+)+)"
    r"(?P<pre>[-~][A-Za-z][A-Za-z0-9.]*)?"
    r"(?:-(?P<revision>[0-9][A-Za-z0-9.~+]*))?"
)


class AdvisoryError(RuntimeError):
    """Raised when the bundled advisory data cannot be loaded or is invalid."""


@dataclass(frozen=True, slots=True)
class Advisory:
    advisory_id: str
    component: str
    affected: str
    fixed_version: Version
    title: str
    severity: Severity
    source: str
    cvss: float | None = None
    #: Pre-releases that sort at or above `fixed_version` yet were affected
    #: (e.g. a release candidate of the next branch cut before the fix).
    also_affected: tuple[Version, ...] = ()


def extract_version(text: str) -> Version | None:
    """Extract the first dotted version number from arbitrary tool output.

    Pre-release suffixes are preserved (``1.17.8-rc.1`` and the Debian form
    ``1.17.8~rc.1-1`` both yield ``1.17.8rc1``, which sorts below ``1.17.8``)
    and trailing distribution revisions (``-1``, ``-0ubuntu1``) are dropped.
    """
    match = _VERSION_RE.search(text)
    if match is None:
        return None
    candidates = [match.group("release")]
    pre = match.group("pre")
    if pre:
        candidates.insert(0, match.group("release") + pre.replace("~", "-"))
    for candidate in candidates:
        try:
            return Version(candidate)
        except InvalidVersion:
            logger.debug("unparseable version fragment %r", candidate)
    return None


def load_advisories() -> list[Advisory]:
    """Load the advisories shipped inside the package as data."""
    resource = files("gpu_posture.data").joinpath(ADVISORY_RESOURCE)
    try:
        raw = yaml.safe_load(resource.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise AdvisoryError(f"cannot read {ADVISORY_RESOURCE}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("advisories"), list):
        raise AdvisoryError(f"{ADVISORY_RESOURCE} must contain an 'advisories' list")
    advisories = [_build(entry) for entry in raw["advisories"]]
    return sorted(advisories, key=lambda advisory: advisory.fixed_version)


def _build(entry: Any) -> Advisory:
    if not isinstance(entry, dict):
        raise AdvisoryError("each advisory entry must be a mapping")
    try:
        fixed = Version(str(entry["fixed"]))
        severity = Severity[str(entry["severity"]).upper()]
        cvss = entry.get("cvss")
        also = entry.get("also-affected", [])
        if not isinstance(also, list):
            raise AdvisoryError(f"advisory {entry.get('id', '?')}: also-affected must be a list")
        return Advisory(
            advisory_id=str(entry["id"]),
            component=str(entry["component"]),
            affected=str(entry["affected"]),
            fixed_version=fixed,
            title=str(entry["title"]),
            severity=severity,
            source=str(entry["source"]),
            cvss=float(cvss) if cvss is not None else None,
            also_affected=tuple(Version(str(version)) for version in also),
        )
    except KeyError as exc:
        raise AdvisoryError(f"advisory entry missing key {exc}") from exc
    except (InvalidVersion, ValueError) as exc:
        raise AdvisoryError(f"invalid advisory entry {entry.get('id', '?')}: {exc}") from exc
