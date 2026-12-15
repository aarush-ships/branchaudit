# Changelog

## [Unreleased]

### Fixed

- `branchaudit export --with-gates` now exits 1 when a gate fails, matching `review --with-gates`. It used to exit 0, so CI pipelines that export a review could pass on failing tests.

### Security

- The UI server sends a strict `Content-Security-Policy` (`default-src 'none'`, with a per-response nonce for the inline script and style, and `frame-ancestors 'none'`).
- The `Host` header must carry the exact bound port. A portless `Host` is rejected with 403.
- The `gemini` preset passes `--approval-mode default`, and its result is marked `warn` with an explicit note when `GEMINI_SANDBOX` is not set.

## [0.1.0] - 2026-12-08

First public release of BranchAudit.

[0.1.0]: https://github.com/aarush-ships/branchaudit/releases/tag/v0.1.0
