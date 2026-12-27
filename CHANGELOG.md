# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Analysis of Strict-Transport-Security, Content-Security-Policy,
  X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy,
  Permissions-Policy, COOP/COEP/CORP, X-XSS-Protection, version disclosure,
  cookie flags and prefixes, and CORS (wildcard with credentials, null,
  reflected origin probe).
- Transparent scoring: fixed penalty per rule, cookie cap, grades A-F.
- `secheaders` command: URLs with redirect following and an HTTP to HTTPS
  check, offline mode for saved headers, text/JSON/SARIF output,
  `--min-grade` exit status.
- Composite GitHub Action that downloads and verifies the release binary.
- Release binaries for Linux (amd64, arm64), macOS (amd64, arm64) and
  Windows (amd64) with `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/secheaders/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/secheaders/releases/tag/v0.1.0
