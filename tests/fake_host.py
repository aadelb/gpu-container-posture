"""A HostView that replays recorded fixture data (no host access at all)."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from gpu_posture.probes import (
    NOT_PRESENT,
    CommandResult,
    FileContents,
    FileInfo,
    HostView,
)

logger = logging.getLogger(__name__)


class FakeHostView(HostView):
    """Replay a fixture directory: host.yaml plus a mirrored files/ tree.

    ``host.yaml`` schema::

        current_user: investigator
        commands:
          "nvidia-ctk --version": {returncode: 0, stdout: "...", stderr: ""}
        stats:
          "/var/run/docker.sock": {mode: "0666", uid: 0, gid: 132}
        unreadable:
          - "/etc/docker/daemon.json"

    A command with no recorded entry behaves as "binary not found" (run
    returns None); a missing file under ``files/`` behaves as absent and a
    path listed under ``unreadable`` behaves as present but not readable
    (e.g. mode 0600 root:root read by a non-root account).
    """

    def __init__(self, root: Path) -> None:
        self._root = root
        manifest = yaml.safe_load((root / "host.yaml").read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError(f"{root / 'host.yaml'} must contain a mapping")
        self._current_user = str(manifest.get("current_user", "nobody"))
        commands = manifest.get("commands", {})
        self._commands: dict[str, dict[str, Any]] = (
            {str(key): value for key, value in commands.items()}
            if isinstance(commands, dict)
            else {}
        )
        stats = manifest.get("stats", {})
        self._stats: dict[str, dict[str, Any]] = (
            {str(key): value for key, value in stats.items()} if isinstance(stats, dict) else {}
        )
        unreadable = manifest.get("unreadable", [])
        self._unreadable = (
            frozenset(str(path) for path in unreadable) if isinstance(unreadable, list) else ()
        )

    def run(self, argv: Sequence[str]) -> CommandResult | None:
        record = self._commands.get(" ".join(argv))
        if record is None:
            logger.debug("fixture %s: no recorded output for %r", self._root.name, list(argv))
            return None
        return CommandResult(
            argv=tuple(argv),
            returncode=int(record.get("returncode", 0)),
            stdout=str(record.get("stdout", "")),
            stderr=str(record.get("stderr", "")),
        )

    def read_file(self, path: str) -> str | None:
        return self.read_file_checked(path).text

    def read_file_checked(self, path: str) -> FileContents:
        if path in self._unreadable:
            return FileContents(text=None, problem="permission denied (recorded as unreadable)")
        try:
            return FileContents(
                text=(self._root / "files" / path.lstrip("/")).read_text(encoding="utf-8")
            )
        except FileNotFoundError:
            return FileContents(text=None, problem=NOT_PRESENT)
        except OSError as exc:
            return FileContents(text=None, problem=str(exc) or "unreadable")

    def stat(self, path: str) -> FileInfo | None:
        record = self._stats.get(path)
        if record is None:
            return None
        return FileInfo(
            mode=int(str(record["mode"]), 8),
            uid=int(record.get("uid", 0)),
            gid=int(record.get("gid", 0)),
        )

    def list_dir(self, path: str) -> list[str] | None:
        directory = self._root / "files" / path.lstrip("/")
        try:
            return sorted(entry.name for entry in directory.iterdir())
        except OSError:
            return None

    def current_user(self) -> str:
        return self._current_user
