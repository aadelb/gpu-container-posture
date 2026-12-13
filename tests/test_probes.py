"""Unit tests for the live HostView (real subprocesses, no network)."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from gpu_posture.probes import LiveHostView


def test_run_captures_output() -> None:
    result = LiveHostView().run(["echo", "hello"])
    assert result is not None
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"
    assert result.argv == ("echo", "hello")


def test_run_missing_binary_returns_none() -> None:
    assert LiveHostView().run(["gpu-posture-no-such-binary"]) is None


def test_run_missing_binary_logs_at_debug_not_info(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Absent binaries are routine (no rpm on Debian, no toolkit installed);
    # they must not pollute the default INFO-level log.
    with caplog.at_level(logging.DEBUG, logger="gpu_posture.probes"):
        LiveHostView().run(["gpu-posture-no-such-binary"])
    records = [r for r in caplog.records if "command not found" in r.getMessage()]
    assert records
    assert records[0].levelno == logging.DEBUG


def test_every_probe_logs_at_debug(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    # --verbose promises a debug log of every probe on stderr; each probe
    # method must leave a DEBUG record identifying what it touched.
    target = tmp_path / "note.txt"
    target.write_text("contents", encoding="utf-8")
    view = LiveHostView()
    with caplog.at_level(logging.DEBUG, logger="gpu_posture.probes"):
        view.run(["echo", "hello"])
        view.read_file(str(target))
        view.stat(str(target))
        view.list_dir(str(tmp_path))
    messages = [record.getMessage() for record in caplog.records]
    assert any("echo hello" in message for message in messages)
    assert any(f"read {target}" in message for message in messages)
    assert any(f"stat {target}" in message for message in messages)
    assert any(f"list {tmp_path}" in message for message in messages)
    assert all(record.levelno == logging.DEBUG for record in caplog.records)


def test_run_captures_failure() -> None:
    result = LiveHostView().run(["false"])
    assert result is not None
    assert result.returncode != 0


def test_read_file_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "note.txt"
    target.write_text("contents", encoding="utf-8")
    assert LiveHostView().read_file(str(target)) == "contents"
    assert LiveHostView().read_file(str(tmp_path / "missing.txt")) is None


def test_read_file_non_utf8_is_unreadable_not_a_crash(tmp_path: Path) -> None:
    target = tmp_path / "binary.conf"
    target.write_bytes(b"\xff\xfe\x00bad")
    view = LiveHostView()
    assert view.read_file(str(target)) is None
    contents = view.read_file_checked(str(target))
    assert contents.text is None
    assert contents.problem == "not valid UTF-8 text"


def test_read_file_checked_distinguishes_missing_from_unreadable(tmp_path: Path) -> None:
    view = LiveHostView()
    missing = view.read_file_checked(str(tmp_path / "missing.txt"))
    assert missing.text is None
    assert missing.problem == "not present"
    # reading a directory fails with an OSError, not "missing"
    unreadable = view.read_file_checked(str(tmp_path))
    assert unreadable.text is None
    assert unreadable.problem is not None
    assert unreadable.problem != "not present"


def test_run_with_undecodable_output_does_not_raise() -> None:
    result = LiveHostView().run(["sh", "-c", "printf 'a\\xffb'"])
    assert result is not None
    assert result.returncode == 0
    assert result.stdout.startswith("a") and result.stdout.endswith("b")


def test_stat_reports_mode_and_owner(tmp_path: Path) -> None:
    target = tmp_path / "socketish"
    target.write_text("", encoding="utf-8")
    target.chmod(0o640)
    info = LiveHostView().stat(str(target))
    assert info is not None
    assert info.mode & 0o777 == 0o640
    assert info.uid == os.getuid()
    assert LiveHostView().stat(str(tmp_path / "missing")) is None


def test_list_dir_sorted(tmp_path: Path) -> None:
    (tmp_path / "b").write_text("", encoding="utf-8")
    (tmp_path / "a").write_text("", encoding="utf-8")
    assert LiveHostView().list_dir(str(tmp_path)) == ["a", "b"]
    assert LiveHostView().list_dir(str(tmp_path / "missing")) is None


def test_current_user_is_a_name() -> None:
    assert isinstance(LiveHostView().current_user(), str)
    assert LiveHostView().current_user() != ""
