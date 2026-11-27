## Summary

<!-- What does this PR change, and why? Link related issues (Fixes #123). -->

## Type of change

- [ ] Bug fix
- [ ] New check
- [ ] Enhancement to an existing check / output
- [ ] Documentation
- [ ] Refactoring / tooling

## Checklist

- [ ] `ruff check src tests` and `ruff format --check src tests` pass
- [ ] `mypy` passes
- [ ] `pytest --cov` passes, and new code has tests that use mocks (no real network)
- [ ] The change stays **passive** (no payloads, brute forcing or state-changing requests)
- [ ] New findings have a stable ID, remediation and reference link
- [ ] README and `CHANGELOG.md` are updated if behaviour changed
