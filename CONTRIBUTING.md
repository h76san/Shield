# Contributing to WebShield

Thanks for helping make the web a bit safer! Bug reports, new checks, docs and
test improvements are all welcome.

## Ground rules

- **Passive only.** Checks may only send requests a normal browser would send.
  No attack payloads, no path brute forcing, no fuzzing, no state-changing
  requests (POST/PUT/DELETE). New checks that need more than one extra request
  per target need a good justification in the PR.
- **No real network in tests.** Use `respx` for HTTP and the `FakeDNS` /
  `make_tls` helpers from `tests/conftest.py`.
- Be kind. This project follows the
  [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Development setup

```bash
git clone https://github.com/OWNER/webshield.git
cd webshield
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Before pushing, make sure all of these pass (CI runs the same commands on
Python 3.10, 3.11 and 3.12):

```bash
ruff check src tests
ruff format --check src tests
mypy
pytest --cov
```

## Adding a check

1. Add `src/webshield/checks/<name>.py` with a `BaseCheck` subclass
   (see the README section "Adding a new check").
2. Give each finding a stable, upper-case `id` prefixed with the check's area
   (e.g. `HDR-…`, `TLS-…`) — users rely on IDs in CI, so do not rename them.
3. Pick severities consistently:
   - **critical**: users are exposed right now (expired cert, no TLS on an HTTPS site)
   - **high**: directly exploitable misconfiguration (CORS with credentials, active mixed content)
   - **medium**: missing important defence-in-depth (HSTS, CSP, clickjacking)
   - **low**: hardening and best practice
   - **info**: context, no score impact
4. Always fill `remediation` and `reference` (OWASP, MDN or an RFC).
5. Add tests in `tests/checks/test_<name>.py` covering the good case and
   every finding.
6. Document the check in the README "Checks" table and in `CHANGELOG.md`.

## Commit messages and pull requests

- Use clear, imperative commit messages, e.g. `Add SRI check for external scripts`.
  [Conventional Commits](https://www.conventionalcommits.org/) prefixes
  (`feat:`, `fix:`, `docs:`) are appreciated.
- Keep PRs focused; one feature or fix per PR.
- Fill in the PR template checklist.

## Releasing (maintainers)

1. Update `__version__` in `src/webshield/__init__.py` and `CHANGELOG.md`.
2. Commit, tag `vX.Y.Z` and push the tag.
3. Create a GitHub release from the tag.
