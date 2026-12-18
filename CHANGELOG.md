# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-18

### Added

- Added `sshd -T` effective configuration parser and `--input-format {auto,sshd_config,sshd-t}`.
- Added `gateway_ports_enabled`, `permit_tunnel`, `hostbased_authentication`, `ignore_rhosts_disabled`, and Match-block override rules.
- Match blocks are now audited instead of ignored.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.2.0]: https://github.com/noahv10fox-byte/ssh-config-audit/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/ssh-config-audit/releases/tag/v0.1.0
