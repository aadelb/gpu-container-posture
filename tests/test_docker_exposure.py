"""Unit tests for Docker daemon exposure checks."""

from __future__ import annotations

from pathlib import Path

from gpu_posture.checks import docker_exposure
from gpu_posture.models import Severity, Status
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def by_id(host: FakeHostView) -> dict[str, object]:
    return {f.check_id: f for f in docker_exposure.run_checks(host)}  # type: ignore[misc]


def test_weak_host_exposure_failures(weak_host: FakeHostView) -> None:
    findings = by_id(weak_host)
    group = findings["docker-group-members"]
    assert group.status is Status.FAIL
    assert group.severity is Severity.MEDIUM
    assert "alice" in group.evidence and "bob" in group.evidence
    socket = findings["docker-socket-permissions"]
    assert socket.status is Status.FAIL
    assert socket.severity is Severity.HIGH
    assert "0666" in socket.evidence
    tcp = findings["docker-tcp-listener"]
    assert tcp.status is Status.FAIL
    assert tcp.severity is Severity.HIGH
    assert "tcp://0.0.0.0:2375" in tcp.evidence
    assert findings["docker-userns-remap"].status is Status.FAIL
    assert findings["docker-rootless"].status is Status.FAIL
    assert findings["docker-no-new-privileges"].status is Status.FAIL


def test_hardened_host_exposure_passes(hardened_host: FakeHostView) -> None:
    findings = by_id(hardened_host)
    assert findings["docker-group-members"].status is Status.PASS
    socket = findings["docker-socket-permissions"]
    assert socket.status is Status.PASS
    assert socket.severity is Severity.INFO
    assert findings["docker-tcp-listener"].status is Status.PASS
    assert findings["docker-userns-remap"].status is Status.PASS
    rootless = findings["docker-rootless"]
    assert rootless.status is Status.PASS
    assert rootless.severity is Severity.INFO
    assert findings["docker-no-new-privileges"].status is Status.PASS


def test_bare_host_reports_unknowns(tmp_path: Path) -> None:
    findings = by_id(FakeHostView(write_host(tmp_path)))
    assert findings["docker-group-members"].status is Status.UNKNOWN
    rootless = findings["docker-rootless"]
    assert rootless.status is Status.UNKNOWN
    assert findings["docker-userns-remap"].status is Status.UNKNOWN
    assert findings["docker-tcp-listener"].status is Status.PASS


def test_tcp_with_tlsverify_passes(tmp_path: Path) -> None:
    root = write_host(tmp_path)
    docker_dir = root / "files" / "etc" / "docker"
    docker_dir.mkdir(parents=True)
    (docker_dir / "daemon.json").write_text(
        '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}', encoding="utf-8"
    )
    findings = by_id(FakeHostView(root))
    tcp = findings["docker-tcp-listener"]
    assert tcp.status is Status.PASS
    assert tcp.severity is Severity.LOW


def test_socket_owned_by_non_root_fails(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            stats={"/var/run/docker.sock": {"mode": "0660", "uid": 1000, "gid": 132}},
        )
    )
    findings = by_id(host)
    socket = findings["docker-socket-permissions"]
    assert socket.status is Status.FAIL
    assert "uid 1000" in socket.summary


def test_group_absent_reports_pass(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={"getent group docker": {"returncode": 2, "stdout": "", "stderr": ""}},
        )
    )
    findings = by_id(host)
    assert findings["docker-group-members"].status is Status.PASS


def _daemon_json_host(tmp_path: Path, subdir: str, daemon_json: str) -> FakeHostView:
    case_dir = tmp_path / subdir
    case_dir.mkdir()
    docker_dir = case_dir / "files" / "etc" / "docker"
    docker_dir.mkdir(parents=True)
    (docker_dir / "daemon.json").write_text(daemon_json, encoding="utf-8")
    return FakeHostView(write_host(case_dir))


def test_hosts_null_does_not_crash(tmp_path: Path) -> None:
    host = _daemon_json_host(tmp_path, "hosts-null", '{"hosts": null}')
    findings = by_id(host)
    tcp = findings["docker-tcp-listener"]
    assert tcp.status is Status.PASS
    assert "unset" in tcp.evidence


def test_tcp_scheme_case_and_bare_host_port_detected(tmp_path: Path) -> None:
    for index, entry in enumerate(("TCP://0.0.0.0:2375", "0.0.0.0:2375")):
        host = _daemon_json_host(tmp_path, f"tcp-{index}", f'{{"hosts": ["{entry}"]}}')
        finding = by_id(host)["docker-tcp-listener"]
        assert finding.status is Status.FAIL, entry
        assert entry in finding.evidence


def test_empty_userns_remap_is_not_treated_as_enabled(tmp_path: Path) -> None:
    case_dir = tmp_path / "userns-empty"
    case_dir.mkdir()
    docker_dir = case_dir / "files" / "etc" / "docker"
    docker_dir.mkdir(parents=True)
    (docker_dir / "daemon.json").write_text('{"userns-remap": ""}', encoding="utf-8")
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker info --format {{json .SecurityOptions}}": {
                    "returncode": 0,
                    "stdout": '["name=seccomp,profile=builtin"]\n',
                    "stderr": "",
                }
            },
        )
    )
    assert by_id(host)["docker-userns-remap"].status is Status.FAIL


def test_userns_unknown_when_docker_info_unreadable(tmp_path: Path) -> None:
    # daemon.json readable but no userns-remap key, and docker info needs
    # root/docker-group: userns may still come from dockerd flags, so the
    # check must report unknown instead of failing on unread evidence.
    host = _daemon_json_host(
        tmp_path, "userns-unknown", '{"hosts": ["unix:///var/run/docker.sock"]}'
    )
    finding = by_id(host)["docker-userns-remap"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW
    assert "docker info is not readable" in finding.evidence


def test_socket_scoped_to_docker_group_names_it(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            stats={"/var/run/docker.sock": {"mode": "0660", "uid": 0, "gid": 132}},
            commands={
                "getent group 132": {
                    "returncode": 0,
                    "stdout": "docker:x:132:alice\n",
                    "stderr": "",
                }
            },
        )
    )
    finding = by_id(host)["docker-socket-permissions"]
    assert finding.status is Status.PASS
    assert "docker group" in finding.summary
    assert "group docker" in finding.evidence


def test_socket_group_other_than_docker_reported_accurately(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            stats={"/var/run/docker.sock": {"mode": "0660", "uid": 0, "gid": 1000}},
            commands={
                "getent group 1000": {"returncode": 0, "stdout": "users:x:1000:\n", "stderr": ""}
            },
        )
    )
    finding = by_id(host)["docker-socket-permissions"]
    assert finding.status is Status.PASS
    assert "group users" in finding.summary
    assert "docker group" not in finding.summary


def test_socket_root_only_mode_scoped_to_root(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(tmp_path, stats={"/var/run/docker.sock": {"mode": "0600", "uid": 0, "gid": 0}})
    )
    finding = by_id(host)["docker-socket-permissions"]
    assert finding.status is Status.PASS
    assert "root only" in finding.summary


def test_unreadable_daemon_json_reports_unknown(tmp_path: Path) -> None:
    case_dir = tmp_path / "unreadable"
    case_dir.mkdir()
    host = FakeHostView(write_host(case_dir, unreadable=["/etc/docker/daemon.json"]))
    findings = by_id(host)
    finding = findings["docker-daemon-json"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW
    assert "not readable" in finding.summary
    # the daemon findings that silently PASS/FAIL on absent data are withheld
    assert "docker-tcp-listener" not in findings
    assert "docker-userns-remap" not in findings
    assert "docker-no-new-privileges" not in findings


def test_daemon_json_not_an_object_reports_unknown(tmp_path: Path) -> None:
    host = _daemon_json_host(tmp_path, "not-object", "[]")
    findings = by_id(host)
    finding = findings["docker-daemon-json"]
    assert finding.status is Status.UNKNOWN
    assert "docker-tcp-listener" not in findings
