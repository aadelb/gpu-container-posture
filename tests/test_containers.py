"""Unit tests for running-container checks."""

from __future__ import annotations

import json
from pathlib import Path

from gpu_posture.checks import containers
from gpu_posture.models import Severity, Status
from tests.conftest import write_host
from tests.fake_host import FakeHostView


def by_id(host: FakeHostView) -> dict[str, object]:
    return {f.check_id: f for f in containers.run_checks(host)}  # type: ignore[misc]


def _inspect_command(container: dict) -> dict:
    return {
        "returncode": 0,
        "stdout": json.dumps([container]),
        "stderr": "",
    }


def test_weak_host_container_failures(weak_host: FakeHostView) -> None:
    findings = by_id(weak_host)
    expected_high = (
        "container-privileged",
        "container-host-namespaces",
        "container-docker-socket-mount",
        "container-host-etc-mounts",
        "container-sysadmin-capability",
    )
    for check_id in expected_high:
        finding = findings[check_id]
        assert finding.status is Status.FAIL, check_id
        assert finding.severity is Severity.HIGH, check_id
    assert "gpu-trainer" in findings["container-privileged"].evidence
    assert "host PID namespace" in findings["container-host-namespaces"].evidence
    assert "host IPC namespace" in findings["container-host-namespaces"].evidence
    assert "host network namespace" in findings["container-host-namespaces"].evidence
    assert "/var/run/docker.sock" in findings["container-docker-socket-mount"].evidence
    assert "/etc" in findings["container-host-etc-mounts"].evidence
    assert "SYS_ADMIN" in findings["container-sysadmin-capability"].evidence
    assert findings["container-all-gpus"].status is Status.FAIL
    assert findings["container-all-gpus"].severity is Severity.MEDIUM
    assert findings["container-root-user"].status is Status.FAIL
    assert "gpu-trainer" in findings["container-root-user"].evidence
    assert "notebook" not in findings["container-root-user"].evidence


def test_weak_host_unpinned_images(weak_host: FakeHostView) -> None:
    finding = by_id(weak_host)["container-image-pinning"]
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.LOW
    assert "gpu-trainer" in finding.evidence
    assert "notebook" in finding.evidence
    assert "latest" in finding.evidence


def test_hardened_host_containers_pass(hardened_host: FakeHostView) -> None:
    findings = by_id(hardened_host)
    for check_id, finding in findings.items():
        assert finding.status is Status.PASS, check_id
    assert "1 running container" in str(findings["container-privileged"].summary)


def test_docker_unreadable_reports_unknown(tmp_path: Path) -> None:
    findings = by_id(FakeHostView(write_host(tmp_path)))
    finding = findings["containers-readable"]
    assert finding.status is Status.UNKNOWN
    assert finding.severity is Severity.LOW
    assert "docker CLI not available" in finding.evidence


def test_docker_permission_denied_reports_unknown(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "docker ps -q": {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": (
                        "permission denied while trying to connect to the Docker daemon socket\n"
                    ),
                }
            },
        )
    )
    findings = by_id(host)
    assert findings["containers-readable"].status is Status.UNKNOWN
    assert "permission denied" in findings["containers-readable"].evidence


def test_no_running_containers(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={"docker ps -q": {"returncode": 0, "stdout": "", "stderr": ""}},
        )
    )
    findings = by_id(host)
    running = findings["containers-running"]
    assert running.status is Status.PASS
    assert running.severity is Severity.INFO


def test_digest_pinned_image_is_not_flagged(tmp_path: Path) -> None:
    host = FakeHostView(
        write_host(
            tmp_path,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n", "stderr": ""},
                "docker inspect abc123": _inspect_command(
                    {
                        "Name": "/pinned",
                        "Config": {"Image": "redis@sha256:deadbeef", "User": "999"},
                        "HostConfig": {"Privileged": False},
                        "Mounts": [],
                    }
                ),
            },
        )
    )
    findings = by_id(host)
    assert "container-image-pinning" not in findings or (
        findings["container-image-pinning"].status is Status.PASS
    )
