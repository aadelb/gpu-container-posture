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
    assert findings["container-image-pinning"].status is Status.PASS


def _container_host(tmp_path: Path, subdir: str, container: dict) -> FakeHostView:
    case_dir = tmp_path / subdir
    case_dir.mkdir()
    return FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n", "stderr": ""},
                "docker inspect abc123": _inspect_command(container),
            },
        )
    )


def test_cap_prefixed_and_capall_are_flagged(tmp_path: Path) -> None:
    for index, cap in enumerate(("CAP_SYS_ADMIN", "ALL")):
        host = _container_host(
            tmp_path,
            f"cap-{index}",
            {
                "Name": "/capped",
                "Config": {"Image": "redis:7", "User": "999"},
                "HostConfig": {"Privileged": False, "CapAdd": [cap]},
                "Mounts": [],
            },
        )
        finding = by_id(host)["container-sysadmin-capability"]
        assert finding.status is Status.FAIL, cap
        assert cap in finding.evidence


def test_root_user_with_numeric_uid_and_gid_spec_flagged(tmp_path: Path) -> None:
    # docker accepts --user 0:1000 and --user root:1000; both resolve to
    # uid 0 inside the container.
    for index, user in enumerate(("0:1000", "root:wheel")):
        host = _container_host(
            tmp_path,
            f"user-{index}",
            {
                "Name": "/rootish",
                "Config": {"Image": "redis:7", "User": user},
                "HostConfig": {"Privileged": False},
                "Mounts": [],
            },
        )
        finding = by_id(host)["container-root-user"]
        assert finding.status is Status.FAIL, user
        assert user in finding.evidence


def test_etc_file_mount_allowed_but_sensitive_directories_flagged(tmp_path: Path) -> None:
    host = _container_host(
        tmp_path,
        "etc-file",
        {
            "Name": "/tz",
            "Config": {"Image": "redis:7", "User": "999"},
            "HostConfig": {"Privileged": False},
            "Mounts": [{"Source": "/etc/localtime", "Destination": "/etc/localtime"}],
        },
    )
    assert by_id(host)["container-host-etc-mounts"].status is Status.PASS
    for index, source in enumerate(("/run", "/proc", "/sys", "/dev")):
        host = _container_host(
            tmp_path,
            f"sensitive-{index}",
            {
                "Name": "/wide",
                "Config": {"Image": "redis:7", "User": "999"},
                "HostConfig": {"Privileged": False},
                "Mounts": [{"Source": source, "Destination": "/host" + source}],
            },
        )
        finding = by_id(host)["container-host-etc-mounts"]
        assert finding.status is Status.FAIL, source
        assert source in finding.evidence


def test_all_gpus_via_device_requests_flagged(tmp_path: Path) -> None:
    # docker run --gpus all: no env var is set; the request lives in
    # HostConfig.DeviceRequests with Count -1.
    host = _container_host(
        tmp_path,
        "gpus-all",
        {
            "Name": "/trainer",
            "Config": {"Image": "pytorch/pytorch:2.3", "User": "1000"},
            "HostConfig": {"Privileged": False, "DeviceRequests": [{"Driver": "", "Count": -1}]},
            "Mounts": [],
        },
    )
    finding = by_id(host)["container-all-gpus"]
    assert finding.status is Status.FAIL
    assert "DeviceRequests" in finding.evidence


def test_all_gpus_via_cdi_device_flagged(tmp_path: Path) -> None:
    host = _container_host(
        tmp_path,
        "cdi-all",
        {
            "Name": "/trainer",
            "Config": {"Image": "pytorch/pytorch:2.3", "User": "1000"},
            "HostConfig": {"Privileged": False, "DeviceIDs": ["nvidia.com/gpu=all"]},
            "Mounts": [],
        },
    )
    finding = by_id(host)["container-all-gpus"]
    assert finding.status is Status.FAIL
    assert "nvidia.com/gpu=all" in finding.evidence


def test_gpus_device_list_on_baked_all_image_not_flagged(tmp_path: Path) -> None:
    # Official nvidia/cuda images bake NVIDIA_VISIBLE_DEVICES=all into
    # Config.Env; docker run --gpus '"device=0"' records the pin in
    # HostConfig.DeviceRequests and does NOT append NVIDIA_VISIBLE_DEVICES=0
    # to Config.Env. The request pins the devices, so the baked "all" never
    # takes effect and the container must not be flagged.
    host = _container_host(
        tmp_path,
        "gpus-device-list",
        {
            "Name": "/trainer",
            "Config": {
                "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                "User": "1000",
                "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
            },
            "HostConfig": {
                "Privileged": False,
                "DeviceRequests": [{"Driver": "", "Count": 0, "DeviceIDs": ["0"]}],
            },
            "Mounts": [],
        },
    )
    assert by_id(host)["container-all-gpus"].status is Status.PASS


def test_gpus_count_pin_on_baked_all_image_not_flagged(tmp_path: Path) -> None:
    # docker run --gpus 1: Count 1 with no DeviceIDs; the engine picks and
    # pins one GPU, again without touching Config.Env.
    host = _container_host(
        tmp_path,
        "gpus-count",
        {
            "Name": "/trainer",
            "Config": {
                "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                "User": "1000",
                "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
            },
            "HostConfig": {
                "Privileged": False,
                "DeviceRequests": [{"Driver": "", "Count": 1}],
            },
            "Mounts": [],
        },
    )
    assert by_id(host)["container-all-gpus"].status is Status.PASS


def test_cdi_pin_on_baked_all_image_not_flagged(tmp_path: Path) -> None:
    # docker run --device nvidia.com/gpu=0 (CDI): the pin lands in
    # HostConfig.DeviceIDs and no NVIDIA_VISIBLE_DEVICES is appended.
    host = _container_host(
        tmp_path,
        "cdi-pin",
        {
            "Name": "/trainer",
            "Config": {
                "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                "User": "1000",
                "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
            },
            "HostConfig": {"Privileged": False, "DeviceIDs": ["nvidia.com/gpu=0"]},
            "Mounts": [],
        },
    )
    assert by_id(host)["container-all-gpus"].status is Status.PASS


def test_gpus_device_all_flagged(tmp_path: Path) -> None:
    # docker run --gpus '"device=all"': DeviceRequests with Count 0 and
    # DeviceIDs ["all"] — every GPU, on an image without baked env.
    host = _container_host(
        tmp_path,
        "gpus-device-all",
        {
            "Name": "/trainer",
            "Config": {"Image": "pytorch/pytorch:2.3", "User": "1000"},
            "HostConfig": {
                "Privileged": False,
                "DeviceRequests": [{"Driver": "", "Count": 0, "DeviceIDs": ["all"]}],
            },
            "Mounts": [],
        },
    )
    finding = by_id(host)["container-all-gpus"]
    assert finding.status is Status.FAIL
    assert "device=all" in finding.evidence


def test_explicit_runc_runtime_beats_nvidia_default_runtime(tmp_path: Path) -> None:
    # --runtime runc on a daemon whose default-runtime is nvidia: the
    # container does not run through the NVIDIA hooks, so an image-baked
    # NVIDIA_VISIBLE_DEVICES=all stays inert.
    case_dir = tmp_path / "explicit-runc"
    case_dir.mkdir()
    docker_dir = case_dir / "files" / "etc" / "docker"
    docker_dir.mkdir(parents=True)
    (docker_dir / "daemon.json").write_text('{"default-runtime": "nvidia"}', encoding="utf-8")
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n", "stderr": ""},
                "docker inspect abc123": _inspect_command(
                    {
                        "Name": "/plain",
                        "Config": {
                            "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                            "User": "1000",
                            "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
                        },
                        "HostConfig": {"Privileged": False, "Runtime": "runc"},
                        "Mounts": [],
                    }
                ),
            },
        )
    )
    assert by_id(host)["container-all-gpus"].status is Status.PASS


def test_image_baked_all_env_without_nvidia_wiring_not_flagged(tmp_path: Path) -> None:
    # A stock nvidia/cuda image carries NVIDIA_VISIBLE_DEVICES=all, but run
    # under plain runc with no --gpus it never reaches any NVIDIA hook.
    host = _container_host(
        tmp_path,
        "unwired",
        {
            "Name": "/plain",
            "Config": {
                "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                "User": "1000",
                "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
            },
            "HostConfig": {"Privileged": False},
            "Mounts": [],
        },
    )
    assert by_id(host)["container-all-gpus"].status is Status.PASS


def test_image_baked_all_env_with_nvidia_default_runtime_flagged(tmp_path: Path) -> None:
    # Same image, but the daemon's default-runtime is nvidia, so every
    # container really does run through the injection hooks.
    case_dir = tmp_path / "wired"
    case_dir.mkdir()
    docker_dir = case_dir / "files" / "etc" / "docker"
    docker_dir.mkdir(parents=True)
    (docker_dir / "daemon.json").write_text('{"default-runtime": "nvidia"}', encoding="utf-8")
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n", "stderr": ""},
                "docker inspect abc123": _inspect_command(
                    {
                        "Name": "/wired",
                        "Config": {
                            "Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
                            "User": "1000",
                            "Env": ["NVIDIA_VISIBLE_DEVICES=all"],
                        },
                        "HostConfig": {"Privileged": False},
                        "Mounts": [],
                    }
                ),
            },
        )
    )
    finding = by_id(host)["container-all-gpus"]
    assert finding.status is Status.FAIL


def test_unparseable_inspect_reports_unknown(tmp_path: Path) -> None:
    # Corrupt docker inspect JSON must not degrade into an empty container
    # record that silently passes most checks.
    case_dir = tmp_path / "corrupt"
    case_dir.mkdir()
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n", "stderr": ""},
                "docker inspect abc123": {
                    "returncode": 0,
                    "stdout": "<not json at all>",
                    "stderr": "",
                },
            },
        )
    )
    findings = by_id(host)
    finding = findings["containers-readable"]
    assert finding.status is Status.UNKNOWN
    assert "no parseable records" in finding.evidence
    assert "container-privileged" not in findings


def test_partially_unparseable_inspect_uses_parsed_records(tmp_path: Path) -> None:
    case_dir = tmp_path / "partial"
    case_dir.mkdir()
    good = {
        "Name": "/good",
        "Config": {"Image": "redis:7", "User": "999"},
        "HostConfig": {"Privileged": True},
        "Mounts": [],
    }
    host = FakeHostView(
        write_host(
            case_dir,
            commands={
                "docker ps -q": {"returncode": 0, "stdout": "abc123\n0badbad\n", "stderr": ""},
                "docker inspect abc123": _inspect_command(good),
                "docker inspect 0badbad": {
                    "returncode": 0,
                    "stdout": "]]] garbage",
                    "stderr": "",
                },
            },
        )
    )
    findings = by_id(host)
    finding = findings["container-privileged"]
    assert finding.status is Status.FAIL
    assert "1 of 1 running container(s)" in finding.summary
