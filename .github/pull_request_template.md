## Summary

What does this PR change, and why?

## Changes

-

## Testing

- [ ] `ruff check .` and `ruff format --check .` pass
- [ ] `mypy` passes (strict)
- [ ] `pytest -q --cov` passes with coverage >= 85%
- [ ] Tests use recorded fixtures only (no host mutations, no network)

## Checklist

- [ ] The tool stays strictly read-only with respect to the host
- [ ] New checks go through the `HostView` interface (no direct I/O)
- [ ] Advisory data includes an authoritative `source` URL
- [ ] README updated if user-visible behaviour changed
