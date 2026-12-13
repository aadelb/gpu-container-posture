"""Unit tests for toolkit config, CDI and daemon.json review."""

from __future__ import annotations

from pathlib import Path

from gpu_posture.checks import config
from gpu_posture.models import Severity, Status
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def by_id(host: FakeHostView) -> dict[str, object]:
    return {f.check_id: f for f in config.run_checks(host)}  # type: ignore[misc]


def test_weak_host_settings_fail(weak_host: FakeHostView) -> None:
    findings = by_id(weak_host)
    assert findings["toolkit-no-cgroups"].status is Status.FAIL
    assert findings["toolkit-no-cgroups"].severity is Severity.MEDIUM
    assert findings["toolkit-cuda-compat-libs"].status is Status.FAIL
    assert findings["toolkit-ldconfig-path"].status is Status.FAIL
    assert findings["toolkit-ldconfig-path"].severity is Severity.LOW
    assert "/tmp/host-ldconfig" in findings["toolkit-ldconfig-path"].evidence
    assert findings["docker-default-runtime"].status is Status.FAIL
    assert "nvidia" in findings["docker-default-runtime"].summary


def test_weak_host_has_no_cdi_specs(weak_host: FakeHostView) -> None:
    findings = by_id(weak_host)
    cdi = findings["cdi-specs"]
    assert cdi.status is Status.PASS
    assert cdi.severity is Severity.INFO
    assert "no CDI specs" in cdi.summary


def test_hardened_host_settings_pass(hardened_host: FakeHostView) -> None:
    findings = by_id(hardened_host)
    for check_id in ("toolkit-no-cgroups", "toolkit-cuda-compat-libs", "toolkit-ldconfig-path"):
        assert findings[check_id].status is Status.PASS, check_id
    cdi = findings["cdi-specs"]
    assert "2 CDI spec" in cdi.summary
    assert "/etc/cdi/nvidia-gpu.yaml" in cdi.evidence
    assert findings["docker-default-runtime"].status is Status.PASS
    assert "runc" in findings["docker-default-runtime"].summary


def test_missing_config_reports_unknown(tmp_path: Path) -> None:
    findings = by_id(FakeHostView(write_host(tmp_path)))
    toolkit_config = findings["toolkit-config"]
    assert toolkit_config.status is Status.UNKNOWN
    assert "defaults" in toolkit_config.summary.lower()


def test_unparseable_config_reports_unknown(tmp_path: Path) -> None:
    root = write_host(tmp_path)
    target = root / "files" / "etc" / "nvidia-container-runtime"
    target.mkdir(parents=True)
    (target / "config.toml").write_text("this is [not valid toml\n", encoding="utf-8")
    findings = by_id(FakeHostView(root))
    assert findings["toolkit-config"].status is Status.UNKNOWN
    assert "unparseable" in findings["toolkit-config"].evidence


def test_unparseable_daemon_json_reports_unknown(tmp_path: Path) -> None:
    root = write_host(tmp_path)
    target = root / "files" / "etc" / "docker"
    target.mkdir(parents=True)
    (target / "daemon.json").write_text("{not json", encoding="utf-8")
    findings = by_id(FakeHostView(root))
    assert findings["docker-default-runtime"].status is Status.UNKNOWN


def _write_toolkit_config(directory: Path, text: str) -> FakeHostView:
    directory.mkdir(parents=True, exist_ok=True)
    write_host(directory)
    target = directory / "files" / "etc" / "nvidia-container-runtime"
    target.mkdir(parents=True)
    (target / "config.toml").write_text(text, encoding="utf-8")
    return FakeHostView(directory)


def test_bare_ldconfig_path_fails_as_container_relative(tmp_path: Path) -> None:
    # A path WITHOUT the leading @ is resolved inside the container rootfs,
    # so even /sbin/ldconfig must not be whitelisted as a stock host path.
    host = _write_toolkit_config(tmp_path, '[nvidia-container-cli]\nldconfig = "/sbin/ldconfig"\n')
    findings = by_id(host)
    finding = findings["toolkit-ldconfig-path"]
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.LOW
    assert "container rootfs" in finding.summary


def test_stock_host_ldconfig_paths_pass(tmp_path: Path) -> None:
    for value in ("@/sbin/ldconfig", "@/sbin/ldconfig.real"):
        case_dir = tmp_path / value.strip("@").replace("/", "_")
        host = _write_toolkit_config(case_dir, f'[nvidia-container-cli]\nldconfig = "{value}"\n')
        finding = by_id(host)["toolkit-ldconfig-path"]
        assert finding.status is Status.PASS, value
        assert "stock host path" in finding.summary


def test_custom_at_prefixed_ldconfig_path_fails_with_host_hint(tmp_path: Path) -> None:
    host = _write_toolkit_config(
        tmp_path, '[nvidia-container-cli]\nldconfig = "@/opt/vendor/ldconfig"\n'
    )
    finding = by_id(host)["toolkit-ldconfig-path"]
    assert finding.status is Status.FAIL
    assert "host rootfs" in finding.remediation


def test_unreadable_toolkit_config_reports_unknown(tmp_path: Path) -> None:
    case_dir = tmp_path / "unreadable"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(case_dir, unreadable=["/etc/nvidia-container-runtime/config.toml"])
    )
    findings = by_id(host)
    finding = findings["toolkit-config"]
    assert finding.status is Status.UNKNOWN
    assert "not readable" in finding.summary


def test_daemon_json_not_an_object_reports_unknown(tmp_path: Path) -> None:
    root = write_host(tmp_path)
    target = root / "files" / "etc" / "docker"
    target.mkdir(parents=True)
    (target / "daemon.json").write_text("[]", encoding="utf-8")
    findings = by_id(FakeHostView(root))
    finding = findings["docker-default-runtime"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW


def test_unreadable_daemon_json_reports_unknown(tmp_path: Path) -> None:
    host = FakeHostView(write_host(tmp_path, unreadable=["/etc/docker/daemon.json"]))
    findings = by_id(host)
    finding = findings["docker-default-runtime"]
    assert finding.status is Status.UNKNOWN
    assert "not readable" in finding.summary
