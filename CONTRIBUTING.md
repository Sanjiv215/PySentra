# Contributing to pysentra

Thank you for contributing to pysentra! pysentra is an authorized-use web application security scanner designed for safe, non-destructive security assessments with live visual reporting.

When contributing, ensure you preserve the core safeguards: **explicit authorization checks, strict rate limiting, audit logging, and non-destructive testing methodology**.

---

## Development Setup

1. **Clone and create a virtual environment:**
   ```sh
   git clone https://github.com/Sanjiv215/PySentra.git
   cd PySentra
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install development dependencies:**
   ```sh
   pip install -e ".[dev]"
   ```

3. **Install pre-commit hooks (optional but recommended):**
   ```sh
   pip install pre-commit
   pre-commit install
   ```

---

## Code Quality & Testing

Keep regression tests reproducible and private: use synthetic files in pytest `tmp_path`, mock outbound HTTP calls (including OSV.dev), and avoid real credentials, reports, or external assessment targets. For dependency coverage regressions, assert the reported status and request count as well as findings. See `tests/test_audit_remediation.py` for existing examples.

Before submitting a pull request, run the test and quality suite:

```sh
# Linting
ruff check .

# Type checking
mypy pysentra/

# Unit & integration tests
pytest
```

---

## Changelog Policy

**Every pull request that introduces new features, bug fixes, or behavioral changes must include an entry in [`CHANGELOG.md`](CHANGELOG.md) under the `[Unreleased]` section.**

### Changelog Entry Template

Add your change under the appropriate subsection in `CHANGELOG.md`:

```markdown
## [Unreleased]

### Added
- <Description of feature> ([#PR_NUMBER](https://github.com/Sanjiv215/PySentra/pull/PR_NUMBER))

### Changed
- <Description of change> ([#PR_NUMBER](https://github.com/Sanjiv215/PySentra/pull/PR_NUMBER))

### Fixed
- <Description of bug fix> ([#PR_NUMBER](https://github.com/Sanjiv215/PySentra/pull/PR_NUMBER))

### Security
- <Description of security improvement> ([#PR_NUMBER](https://github.com/Sanjiv215/PySentra/pull/PR_NUMBER))
```

---

## Security & Ethics Requirements

- **Non-Destructive Only**: Never add checks that modify production state, brute-force credentials, or execute denial-of-service payloads.
- **Privacy**: No telemetry or analytics. Web checks must remain within the authorized target. The existing OSV.dev dependency lookup is a disclosed exception that sends package names, ecosystems, and versions (see [Privacy](README.md#privacy)). Do not add new external data transfers without explicit review and user-facing disclosure.
- **Bound Defaults**: All servers/listeners must default to local loopback (`127.0.0.1`).
