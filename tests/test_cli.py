"""End-to-end CLI tests against recorded fixtures (no host or network access)."""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

import pytest

from gpu_posture.advisories import AdvisoryError
from gpu_posture.cli import main
from gpu_posture.probes import HostView
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def test_check_json_weak_host_exits_nonzero(
    weak_host: FakeHostView, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        ["check", "--format", "json", "--fail-on", "low"],
        host_factory=lambda: weak_host,
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 1
    assert payload["summary"]["fail"] > 15
    assert payload["exit_code"] == 1
    check_ids = {finding["check"] for finding in payload["findings"]}
    assert "toolkit-version" in check_ids
    assert "container-privileged" in check_ids


def test_check_table_hardened_host_exits_zero(
    hardened_host: FakeHostView, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["check", "--fail-on", "low"], host_factory=lambda: hardened_host)
    captured = capsys.readouterr()
    assert code == 0
    assert "gpu-posture" in captured.out
    assert "fail-on: low" in captured.out
    assert "exit 0" in captured.out


def test_check_table_weak_host_default_fail_on_high(
    weak_host: FakeHostView, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["check"], host_factory=lambda: weak_host)
    assert code == 1
    assert "toolkit-version" in capsys.readouterr().out


def test_check_medium_threshold_ignores_low_only_host(tmp_path: Path) -> None:
    # A host whose worst failure is MEDIUM exits 1 at --fail-on medium; a
    # host with only LOW failures exits 0 there (and 1 at --fail-on low).
    medium_dir = tmp_path / "medium"
    medium_dir.mkdir()
    write_host(medium_dir)
    config_dir = medium_dir / "files" / "etc" / "nvidia-container-runtime"
    config_dir.mkdir(parents=True)
    (config_dir / "config.toml").write_text(
        "[nvidia-container-cli]\nno-cgroups = true\n", encoding="utf-8"
    )
    medium_host = FakeHostView(medium_dir)
    assert main(["check", "--fail-on", "medium"], host_factory=lambda: medium_host) == 1

    low_dir = tmp_path / "low-only"
    low_dir.mkdir()
    low_host = FakeHostView(write_host(low_dir))  # userns/nnp fail at LOW only
    assert main(["check", "--fail-on", "medium"], host_factory=lambda: low_host) == 0
    assert main(["check", "--fail-on", "low"], host_factory=lambda: low_host) == 1


def test_advisories_lists_bundled_data(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["advisories"]) == 0
    out = capsys.readouterr().out
    for cve in ("CVE-2024-0132", "CVE-2025-23359", "CVE-2025-23266"):
        assert cve in out
    assert "1.17.8" in out


def test_dunder_main_runs(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["gpu-posture", "advisories"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("gpu_posture", run_name="__main__")
    assert excinfo.value.code == 0
    assert "CVE-2024-0132" in capsys.readouterr().out


def test_invalid_fail_on_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--fail-on", "critical"])
    assert excinfo.value.code == 2


def test_internal_error_exits_two() -> None:
    def broken_factory() -> HostView:
        raise RuntimeError("probe layer exploded")

    assert main(["check"], host_factory=broken_factory) == 2


def test_advisory_load_error_exits_two(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken_load() -> list:
        raise AdvisoryError("malformed data")

    monkeypatch.setattr("gpu_posture.cli.load_advisories", broken_load)
    assert main(["advisories"]) == 2


def test_bare_host_reports_unknowns(tmp_path: Path) -> None:
    host = FakeHostView(write_host(tmp_path))
    code = main(["check", "--format", "json"], host_factory=lambda: host)
    assert code == 0  # unknowns never breach the default high threshold
