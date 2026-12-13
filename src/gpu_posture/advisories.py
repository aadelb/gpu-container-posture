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

_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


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


def extract_version(text: str) -> Version | None:
    """Extract the first dotted version number from arbitrary tool output."""
    match = _VERSION_RE.search(text)
    if match is None:
        return None
    try:
        return Version(match.group(0))
    except InvalidVersion:
        logger.debug("unparseable version fragment %r", match.group(0))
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
        return Advisory(
            advisory_id=str(entry["id"]),
            component=str(entry["component"]),
            affected=str(entry["affected"]),
            fixed_version=fixed,
            title=str(entry["title"]),
            severity=severity,
            source=str(entry["source"]),
            cvss=float(cvss) if cvss is not None else None,
        )
    except KeyError as exc:
        raise AdvisoryError(f"advisory entry missing key {exc}") from exc
    except (InvalidVersion, ValueError) as exc:
        raise AdvisoryError(f"invalid advisory entry {entry.get('id', '?')}: {exc}") from exc
