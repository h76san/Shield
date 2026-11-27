# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-11-28

### Changed

- The GitHub Action and CI now use `actions/checkout`, `actions/setup-python`
  and `actions/upload-artifact` v7 (Node.js 24), removing the Node.js 20
  deprecation warnings for anyone using `h76san/Shield` in their workflows.

## [0.1.0] - 2026-11-28

### Added

- `webshield scan` and `webshield list-checks` commands.
- Nine passive checks: `headers`, `disclosure`, `ssl`, `cookies`, `cors`,
  `methods`, `wellknown`, `mixed_content`, `dns`.
- Scoring engine (0–100) with A+ to F grades and documented weights.
- Terminal, JSON, Markdown and standalone HTML reports.
- `--fail-on` threshold for CI, multiple targets via `--file`.
- Polite HTTP layer: shared cached responses, per-target request budget,
  inter-request delay, timeouts and connection retries.
- Check auto-registration and `webshield.checks` entry-point plugins.
- First-run legal disclaimer.
- Dockerfile and composite GitHub Action.

[Unreleased]: https://github.com/h76san/Shield/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/h76san/Shield/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/h76san/Shield/releases/tag/v0.1.0
