# Changelog

Releases before 0.3.14 are on PyPI and in the git history; this file starts at 0.3.14.

## [1.0.0] - 2026-12-08

### Added

- **personal**: personal domains sync and management (`awsettings.personal`)
- **hygiene**: hygiene settings domain
- **antigravity mode**: cross-platform `awnix`/`windows` runtime and provider mode switching with WSL2 registry bridge (`awsettings.antigravity`)
- **backends**: WSL2 bridge discovery for Windows owner and canonical `profiles.json`

### Fixed

- **backends**: treat explicit `AWSETTINGS_BACKEND_PROFILES` override as authoritative so host/WSL fallback files never mask an unreadable override
- **lint**: resolve ruff import-sorting and naming issues across `awsettings/` and `tests/`

## [0.3.15] - 2026-11-26

### Added

- **domains**: `antigravity`, `awrise`, `awgov`, and custom user-defined domains

## [0.3.14] - 2026-11-08

### Added

- **privacy**: a privacy domain -- search exclusions follow you to every machine
