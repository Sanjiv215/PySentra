# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Reject duplicate JSON object keys and non-finite numbers when loading the local dashboard report.
- Reject ambiguous active-module metadata when exporting reports while preserving module order and existing report files.
- Report exports reject invalid severity values, invalid CVSS scores, and non-finite metadata before replacing an existing JSON/HTML report pair. ([#4](https://github.com/Sanjiv215/PySentra/pull/4))

## [1.3.1] - 2026-12-22

### Security
- **Secret Redaction**: Redacted secret values across local code evidence, cookies, `.env` snippets, JS bundles, API responses, JSON/HTML reports, and audit logs while preserving diagnostic metadata.
- **Offline Dashboard**: Removed external Google Fonts and Chart.js CDN dependencies; added inline SVG doughnut chart, local system font stacks, and strict CSP/security response headers (`nosniff`, `DENY`, `no-referrer`, `no-store`).
- **Proof-Gated IDOR Checks**: Required distinct controlled identity tokens, verified object ownership, and denied unauthenticated access before reporting IDOR; recorded skipped/inconclusive assessments in report metadata.
- **Secret Placeholder Scoping**: Evaluated placeholder heuristics against captured secret values instead of unrelated line text; preserved high-confidence detectors including GCP API keys.
- **Scope & Rate-Limit Enforcement**: Rejected target URLs with embedded credentials or empty hostnames, blocked cross-origin/protocol-relative requests and redirects, rejected `NaN`/`inf`/non-positive rate limits, and honored valid sub-0.1 req/s rates.
- **Owner-Private Atomic Reports**: Created unique timestamp+random report directories with `0700` permissions and atomically wrote `report.json`/`report.html` with `0600` permissions.
- **Manifest & Symlink Safety**: Applied `.gitignore` rules consistently to manifest discovery and skipped symlinks resolving outside the scanned root.

### Fixed
- **OSV Status & Offline Mode**: Distinguished `clean`, `vulnerable`, `offline`, `unavailable`, `invalid_response`, `incomplete`, `unsupported_manifest`, and `no_manifests` states; added `--offline` CLI flag and kept OSV payloads minimal.
- **Dependency Resolution**: Resolved exact Python versions (extras, PEP 440 prereleases/local versions, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`) without treating lower bounds as installed versions; parsed `package-lock.json` v1/v2/v3 with deduplication; parsed Go `require (...)` blocks and full version strings.
- **False-Positive Reduction**: Improved admin-path detection (skipping login pages, soft-404s, SPA catch-alls), restricted reflected-input findings to unencoded HTML responses, tightened SQL error signatures with baseline comparison, parsed multiple `Set-Cookie` headers and attributes strictly, and inspected parsed JSON keys in API checks.
- **CLI & Packaging**: Removed unimplemented `--headless-browser` flag and updated docs; rendered HTML `audit_log`, `dependency_status`, and `assessment_notes` as formatted JSON; guarded clipboard API usage in `dashboard.js`; synchronized fallback versions across package modules.

## [1.3.0] - 2026-09-11

### Security & Accuracy
- **Strict Runtime Evidence Enforcement**: Added validation guards in `Finding` dataclass preventing the instantiation of findings lacking genuine response evidence or matching phantom placeholder titles.
- **Eliminated All Phantom Findings**: Completely removed static informational placeholder findings from all scanning modules.
- **Enhanced Verification**: Added automated unit tests enforcing that invalid/evidence-less findings raise runtime exceptions.

## [1.2.0] - 2026-09-11

### Fixed
- Fixed a bug where scan results returned identical false findings across different target URLs (root causes: unconditional static informational placeholder findings and a missing `Set-Cookie` presence check that caused cookie attribute checks to falsely flag cookie-less targets with blank evidence snippets).
- Attached actual target response headers and body snippets to HSTS, CORS, and cookie findings.
- Added browser User-Agent header to requests to avoid generic WAF/CDN 403 blocks on scanned targets.
- Added automated regression tests verifying findings differ correctly between distinct targets with different security postures.

## [1.1.0] - 2026-09-11

### Added
- **Universal Local Code Scanning (`pysentra scan <path>` / `pysentra scan .`)**:
  - Language-agnostic static analysis without requiring compilers or interpreters.
  - Secret & credential detection across all source files (AWS keys, GCP keys, Stripe keys, private keys, database URIs, API tokens).
  - Dependency vulnerability scanning via the free OSV.dev database across Python (`requirements.txt`), Node (`package.json`), Go (`go.mod`), Ruby (`Gemfile.lock`), and PHP (`composer.json`).
  - Insecure configuration checks (debug mode in code, wildcard CORS, disabled TLS verification).
  - Exposed sensitive file detection (`.env`, private SSH keys, `.pem`/`.key`, database dump files).
  - Static injection risk analysis for Python, JS/TS, PHP, and SQL string concatenation.
- **Zero-Login Single-User Dashboard**:
  - Confirmed all dashboard routes (`/`, `/api/findings`, `/download/json`, `/download/html`) serve immediately without login forms, tokens, or redirects.
  - Robust cross-platform package resource resolution via `importlib.resources`.
  - CWD-relative report generation under `pysentra-reports/`.

### Changed
- CLI `scan` command accepts both web URLs (`http://...`, `https://...`) and local filesystem paths (defaulting to current directory `.`).

## [1.0.0] - 2026-09-11

### Added
- Production-grade v1.0.0 release of pysentra.
- Full Apache-2.0 licensing with accompanying `NOTICE` file.
- `SECURITY.md` defining supported versions and private vulnerability disclosure process.
- `CODE_OF_CONDUCT.md` adopting Contributor Covenant v2.1.
- GitHub issue templates (`bug_report.md`, `feature_request.md`) and pull request template (`PULL_REQUEST_TEMPLATE.md`).
- Dependabot configuration for GitHub Actions and pip dependency updates.
- Pre-commit configuration and CI linting (`ruff`), type checking (`mypy`), and test matrices (`pytest`).
- CLI argument `--bind` defaulting securely to loopback `127.0.0.1`.
- Input validation on target URL, rate limit, and dashboard port.
- Type hints across all modules and `py.typed` marker for PEP 561 compliance.

### Changed
- Dashboard server default binding locked strictly to `127.0.0.1` unless explicitly overridden via `--bind`.
- Version unified and managed strictly via `pyproject.toml`.

## [0.1.0] - 2026-09-11

### Added
- Authorization-gated, rate-limited scanner modules across seven web-security scope areas.
- JSON/HTML reporting and local findings dashboard.
- Intentionally vulnerable local Flask demo application.
