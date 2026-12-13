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
