# pysentra

[![PyPI](https://img.shields.io/pypi/v/pysentra.svg)](https://pypi.org/project/pysentra/) [![Python](https://img.shields.io/pypi/pyversions/pysentra.svg)](https://pypi.org/project/pysentra/) [![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) [![Build](https://github.com/Sanjiv215/PySentra/actions/workflows/test.yml/badge.svg)](https://github.com/Sanjiv215/PySentra/actions/workflows/test.yml)

Local-first security scanner for web applications (DAST) and universal local codebases (SAST + Secrets + Dependencies), featuring a zero-login live vulnerability dashboard.

> **Authorization required** — Use pysentra only against systems and codebases you own or have explicit permission to assess. It rate-limits requests, avoids destructive checks, and requires an authorization confirmation before scanning.

## Privacy

Dependency vulnerability checks send the package name, ecosystem, and version to OSV.dev. They do not send manifest contents, local paths, or scan reports. Web scans also make requests to the target you specify. PySentra does not collect telemetry or analytics. For a local code scan that must not send dependency metadata, use `pysentra scan . --offline`. This skips OSV.dev requests, not web-target requests. Review `dependency_status` in the report: `offline`, `unavailable`, `invalid_response`, `incomplete`, and `unsupported_manifest` are not evidence that dependencies are vulnerability-free.

Scan reports, logs, and artifacts are stored locally in `pysentra-reports/`. Reports can contain sensitive findings from your codebase, so review or redact them before sharing.

## Install

```sh
python -m pip install pysentra
```

For local development, use `python -m pip install -e ".[dev]"` in the activated virtual environment.

## Quickstart

### 1. Scan local code (Universal static & dependency scan)

Scan any repository or folder locally on any device without running the application:

```sh
cd ~/any/project
pysentra scan .
```

Or point to any local directory or file:

```sh
pysentra scan /path/to/repo
```

pysentra automatically inspects files for hardcoded secrets, insecure framework configs, vulnerable dependencies (via OSV.dev), exposed sensitive files, and potential code injection patterns.

### 2. Scan a running web app (DAST)

Run the intentionally vulnerable demo target in one terminal:

```sh
cd demo-vulnerable-app
pip install -r requirements.txt
python app.py
```

Then scan it from the project root:

```sh
pysentra scan http://localhost:5000 --i-am-authorized --target-is-test-app
```

Both modes generate `report.json` and `report.html` in a new timestamp-and-random-suffix subdirectory of `pysentra-reports/` in the current working directory. Each scan gets its own report directory. The dashboard normally uses `http://127.0.0.1:8765` (no login); if that port is occupied, open the actual URL printed in the terminal.

## Dashboard

![Dashboard screenshot placeholder](docs/dashboard-placeholder.svg)

The dashboard provides severity cards, a findings chart, interactive filters, expandable evidence/PoCs, and JSON/HTML export links. It binds to `127.0.0.1` by default and has no login. Keep that default: setting `--bind` to a non-loopback address can expose the findings and downloadable reports to other hosts. Use `Ctrl-C` to stop the dashboard when you finish; `--no-open` only disables automatic browser opening, not the dashboard itself.

## CLI Reference

| Flag | Purpose |
| --- | --- |
| `pysentra scan [target]` | Scan a target URL (`http://...`) or local directory/file path (default: `.`). |
| `--i-am-authorized` | Confirm authorization non-interactively. |
| `--target-is-test-app` | Enable extra safe checks only intended for the bundled test app. |
| `--modules auth,authz,...` | Comma-separated list of web check modules to run. |
| `--auth-token <token>` | First test token for read-only authorization checks. |
| `--second-auth-token <token>` | Second test token; enables cross-user IDOR checks. |
| `--rate-limit <n>` | Maximum requests per second (positive number); default `5`. |
| `--bind <host>` | Host address to bind the dashboard server; default `127.0.0.1`. |
| `--port <port>` | Dashboard server port (integer 1-65535); default `8765`. |
| `--offline` | Skip outbound OSV.dev dependency lookups during local code scans. |
| `--no-open` | Do not automatically open the dashboard in a browser. |

## Architecture

1. **Local Code Scanner (`code_checks`)**: Language-agnostic inspection covering Secrets, Dependencies (OSV.dev), Insecure Configs, Sensitive File Exposure, and Static Code Injection.
2. **Web Application Scanner (`scanner/`)**: Rate-limited, audited assessment covering Auth, AuthZ, Input Validation, API Security, Client-Side Controls, TLS/HSTS, Storage & Privacy, and CORS.
3. **Dashboard & Reporting (`dashboard/`, `report/`)**: Zero-login local web UI and JSON/HTML report generation.

## Troubleshooting

### "pip install --upgrade pysentra" doesn't show the latest version

First check that you are inspecting the same Python environment into which you installed the package:

```sh
python --version
python -m pip show pysentra
```

The displayed version and location identify the installed distribution. If the wrong environment is selected, activate the intended virtual environment before upgrading:

```sh
python -m pip install --upgrade pysentra
```

If a newly published version is not visible yet, retry later. Do not confuse a source checkout with an installed distribution.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Do not add checks that could be destructive, credential-brute-force targets, or bypass safeguards.

