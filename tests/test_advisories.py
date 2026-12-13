"""Unit tests for bundled advisory data and version extraction."""

from __future__ import annotations

from packaging.version import Version

from gpu_posture.advisories import extract_version, load_advisories


def test_bundled_advisories_match_spec() -> None:
    advisories = {a.advisory_id: a for a in load_advisories()}
    assert set(advisories) == {"CVE-2024-0132", "CVE-2025-23359", "CVE-2025-23266"}
    expected_fixes = {
        "CVE-2024-0132": "1.16.2",
        "CVE-2025-23359": "1.17.4",
        "CVE-2025-23266": "1.17.8",
    }
    for advisory_id, fixed in expected_fixes.items():
        advisory = advisories[advisory_id]
        assert advisory.component == "nvidia-container-toolkit"
        assert advisory.fixed_version == Version(fixed)
        assert advisory.source == f"https://nvd.nist.gov/vuln/detail/{advisory_id}"


def test_advisory_metadata() -> None:
    advisories = {a.advisory_id: a for a in load_advisories()}
    assert "TOCTOU" in advisories["CVE-2024-0132"].title
    assert "incomplete fix" in advisories["CVE-2025-23359"].title
    assert advisories["CVE-2025-23266"].cvss == 9.0
    assert advisories["CVE-2024-0132"].cvss is None


def test_extract_version_from_tool_output() -> None:
    assert extract_version(
        "NVIDIA Container Toolkit CLI version 1.15.1 (commit 5a0d2c1)"
    ) == Version("1.15.1")
    assert extract_version("1.16.2-1\n") == Version("1.16.2")
    assert extract_version("NVIDIA container CLI: 1.17.3\nbuild date: 2024") == Version("1.17.3")
    assert extract_version("550.54.15") == Version("550.54.15")


def test_extract_version_keeps_pre_release_suffixes() -> None:
    # 1.17.8-rc.1 must sort BELOW 1.17.8 (the rc predates the final fix),
    # not be truncated to an equal-looking 1.17.8.
    assert extract_version("version 1.17.8-rc.1\n") == Version("1.17.8rc1")
    assert Version("1.17.8rc1") < Version("1.17.8")
    # Debian spelling: ~ marks a pre-release, the trailing -1 is the distro
    # revision and must be dropped.
    assert extract_version("1.17.8~rc.1-1\n") == Version("1.17.8rc1")
    assert extract_version("1.18.0-rc.1") == Version("1.18.0rc1")


def test_extract_version_drops_distribution_revisions() -> None:
    assert extract_version("1.16.2-0ubuntu1\n") == Version("1.16.2")
    assert extract_version("1.16.2-1\n") == Version("1.16.2")
    assert extract_version("1.17.3~rc.2-0ubuntu1") == Version("1.17.3rc2")


def test_cve_2025_23266_lists_next_branch_pre_release() -> None:
    advisories = {a.advisory_id: a for a in load_advisories()}
    assert advisories["CVE-2025-23266"].also_affected == (Version("1.18.0rc1"),)
    assert advisories["CVE-2024-0132"].also_affected == ()
    assert advisories["CVE-2025-23359"].also_affected == ()


def test_extract_version_no_match() -> None:
    assert extract_version("no version in here") is None
    assert extract_version("") is None
    assert extract_version("single 7 digit") is None
