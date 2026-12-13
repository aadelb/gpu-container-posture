"""Shared fixtures: recorded hosts and helpers for ad-hoc fake hosts."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests.fake_host import FakeHostView

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def weak_host() -> FakeHostView:
    return FakeHostView(FIXTURES_DIR / "weak_host")


@pytest.fixture
def hardened_host() -> FakeHostView:
    return FakeHostView(FIXTURES_DIR / "hardened_host")


def write_host(
    tmp_path: Path,
    *,
    commands: dict | None = None,
    stats: dict | None = None,
    unreadable: list[str] | None = None,
) -> Path:
    """Materialise a minimal fixture directory and return its path."""
    manifest = {
        "current_user": "tester",
        "commands": commands or {},
        "stats": stats or {},
        "unreadable": unreadable or [],
    }
    (tmp_path / "host.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return tmp_path
