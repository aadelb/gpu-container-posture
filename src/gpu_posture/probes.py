"""Single host-access abstraction used by every check.

Checks never call ``subprocess`` or touch the filesystem directly; they go
through :class:`HostView`.  The production implementation (:class:`LiveHostView`)
performs read-only probes, and tests substitute recorded fixture outputs.
"""

from __future__ import annotations

import logging
import os
import pwd
import subprocess
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

_COMMAND_TIMEOUT_SECONDS = 15.0

#: FileContents problem marker for a path that does not exist.
NOT_PRESENT = "not present"


@dataclass(frozen=True, slots=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class FileInfo:
    mode: int
    uid: int
    gid: int


@dataclass(frozen=True, slots=True)
class FileContents:
    """Outcome of a checked file read: the text, or why it is unavailable.

    ``problem`` is :data:`NOT_PRESENT` when the path does not exist and a
    short human reason (e.g. a ``PermissionError`` message) otherwise.
    """

    text: str | None
    problem: str | None = None


class HostView(ABC):
    """Read-only view of the host: commands, files and directory listings."""

    @abstractmethod
    def run(self, argv: Sequence[str]) -> CommandResult | None:
        """Run a command; ``None`` when it cannot be executed at all."""

    @abstractmethod
    def read_file(self, path: str) -> str | None:
        """Read a text file; ``None`` when missing or not readable."""

    @abstractmethod
    def read_file_checked(self, path: str) -> FileContents:
        """Read a text file, distinguishing missing from unreadable."""

    @abstractmethod
    def stat(self, path: str) -> FileInfo | None:
        """Stat a path; ``None`` when it does not exist."""

    @abstractmethod
    def list_dir(self, path: str) -> list[str] | None:
        """List a directory (sorted); ``None`` when missing or not readable."""

    @abstractmethod
    def current_user(self) -> str:
        """Name of the account the checker itself runs under."""


class LiveHostView(HostView):
    """HostView backed by real, read-only host probes."""

    def run(self, argv: Sequence[str]) -> CommandResult | None:
        try:
            completed = subprocess.run(
                list(argv),
                capture_output=True,
                timeout=_COMMAND_TIMEOUT_SECONDS,
                check=False,
                encoding="utf-8",
                errors="replace",
            )
        except FileNotFoundError:
            # Absent binaries are expected (no rpm on Debian, no toolkit on
            # GPU-less hosts); keep them out of the default INFO log.
            logger.debug("command not found: %s", argv[0])
            return None
        except subprocess.TimeoutExpired:
            logger.warning(
                "command timed out after %.0fs: %s", _COMMAND_TIMEOUT_SECONDS, " ".join(argv)
            )
            return None
        except OSError as exc:
            logger.warning("command failed to start (%s): %s", " ".join(argv), exc)
            return None
        logger.debug("probe: run %s (rc %d)", " ".join(argv), completed.returncode)
        return CommandResult(
            argv=tuple(argv),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )

    def read_file(self, path: str) -> str | None:
        return self.read_file_checked(path).text

    def read_file_checked(self, path: str) -> FileContents:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except FileNotFoundError:
            return FileContents(text=None, problem=NOT_PRESENT)
        except UnicodeDecodeError:
            logger.debug("cannot decode %s as UTF-8", path)
            return FileContents(text=None, problem="not valid UTF-8 text")
        except OSError as exc:
            logger.debug("cannot read %s: %s", path, exc)
            return FileContents(text=None, problem=str(exc) or "unreadable")
        logger.debug("probe: read %s (%d chars)", path, len(text))
        return FileContents(text=text)

    def stat(self, path: str) -> FileInfo | None:
        try:
            info = os.stat(path)
        except OSError as exc:
            logger.debug("cannot stat %s: %s", path, exc)
            return None
        logger.debug("probe: stat %s (uid %d, gid %d)", path, info.st_uid, info.st_gid)
        return FileInfo(mode=info.st_mode, uid=info.st_uid, gid=info.st_gid)

    def list_dir(self, path: str) -> list[str] | None:
        try:
            entries = sorted(os.listdir(path))
        except OSError as exc:
            logger.debug("cannot list %s: %s", path, exc)
            return None
        logger.debug("probe: list %s (%d entries)", path, len(entries))
        return entries

    def current_user(self) -> str:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            return str(os.getuid())
