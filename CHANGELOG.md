# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Parse sshd_config directives, comments, `Keyword value` and `Keyword=value` forms, and Match blocks.
- Detect root login, empty passwords, password and keyboard-interactive authentication, weak crypto lists, high authentication limits, and forwarding options.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `ssh-config-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/ssh-config-audit/releases/tag/v0.1.0
