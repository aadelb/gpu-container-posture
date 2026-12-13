"""Command-line interface: `gpu-posture check` and `gpu-posture advisories`."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Sequence

from rich.console import Console

from gpu_posture import __version__, report
from gpu_posture.advisories import AdvisoryError, load_advisories
from gpu_posture.checks import run_all_checks
from gpu_posture.models import count_by_status
from gpu_posture.probes import HostView, LiveHostView

logger = logging.getLogger(__name__)

HostFactory = Callable[[], HostView]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gpu-posture",
        description=(
            "Read-only posture checks for Linux hosts running GPU containers "
            "(Docker and the NVIDIA Container Toolkit)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="run all posture checks and report")
    check.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format (default: table)",
    )
    check.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="high",
        help="exit non-zero when a finding at this severity or above fails (default: high)",
    )
    check.add_argument(
        "--verbose", "-v", action="store_true", help="log each probe at DEBUG level to stderr"
    )

    subparsers.add_parser("advisories", help="list the advisories bundled with this tool")
    return parser


def run_checks_command(view: HostView, output_format: str, fail_on: str) -> int:
    findings = run_all_checks(view)
    if output_format == "json":
        sys.stdout.write(report.render_json(findings, fail_on) + "\n")
    else:
        console = Console()
        report.render_table(console, findings, fail_on)
    code = report.exit_code(findings, fail_on)
    counts = count_by_status(findings)
    logger.info(
        "check complete: %d fail, %d unknown, %d pass (fail-on=%s, exit=%d)",
        counts["fail"],
        counts["unknown"],
        counts["pass"],
        fail_on,
        code,
    )
    return code


def main(argv: Sequence[str] | None = None, *, host_factory: HostFactory = LiveHostView) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(getattr(args, "verbose", False))
    try:
        if args.command == "advisories":
            Console().print(report.build_advisories_table(load_advisories()))
            return 0
        return run_checks_command(host_factory(), args.format, args.fail_on)
    except AdvisoryError as exc:
        logger.error("cannot load bundled advisory data: %s", exc)
        return 2
    except Exception:
        logger.exception("unexpected error while running checks")
        return 2


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
