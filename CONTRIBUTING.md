# Contributing

Thanks for helping improve `gpu-container-posture`. The project is small by
design: a single host abstraction, focused check modules and data-driven
advisories. Please keep it that way.

## Development setup

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install -e ".[dev]"
```

## Before opening a pull request

```console
$ ruff check .
$ ruff format --check .
$ mypy
$ pytest -q --cov --cov-fail-under=85
```

All four must pass. CI runs the same gates on Python 3.11 and 3.12.

## Ground rules

- **Read-only, always.** Checks must never mutate the host. All probing goes
  through the `HostView` interface (`src/gpu_posture/probes.py`); do not call
  `subprocess` or touch the filesystem directly in a check.
- **Tests run against fixtures.** Record command outputs and files under
  `tests/fixtures/<host-name>/` (see `host.yaml` in either bundled host) and
  write tests against `FakeHostView`. Tests must not need network access,
  root, Docker or a GPU.
- **Advisories are data.** Add entries to
  `src/gpu_posture/data/advisories.yaml` with an authoritative `source` URL;
  never encode version knowledge in code.
- **Module hygiene.** Modules stay under 300 lines and functions under 50;
  type hints everywhere; diagnostics via `logging`, never `print`.
- **Commits.** Conventional-commit subjects
  (`feat:`, `fix:`, `docs:`, `test:`, `build:`, `refactor:`), one logical
  change per commit.

## Reporting a security issue

Please open a private security advisory on the repository rather than a public
issue for anything exploitable in the checker itself.
