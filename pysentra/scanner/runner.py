"""Scanner runner and orchestration for web applications and local codebases."""

import math
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from pysentra.audit.logger import AuditLogger
from pysentra.redact import redact_text, redact_url
from pysentra.report.aggregator import write_report
from pysentra.report.models import Finding

from . import (
    api_checks,
    auth_checks,
    authz_checks,
    client_side_checks,
    code_checks,
    cors_checks,
    input_checks,
    storage_privacy_checks,
    tls_checks,
)

MODULES: Dict[str, Any] = {
    "auth": auth_checks,
    "authz": authz_checks,
    "input": input_checks,
    "api": api_checks,
    "client": client_side_checks,
    "tls": tls_checks,
    "storage": storage_privacy_checks,
}


class FailedResponse:
    """Fallback response object returned when network requests encounter exceptions."""

    status_code: int = 0
    text: str = ""
    headers: Dict[str, str] = {}

    def __init__(self, message: str) -> None:
        self.text = message


def _url_origin(url: str) -> Tuple[str, str, int]:
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("Control characters are not permitted in target URLs")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        raise ValueError("Invalid HTTP(S) URL origin")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded URL credentials are not permitted")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    if port == 0:
        raise ValueError("Port zero is not a valid HTTP(S) destination")
    return scheme, host, port


class ScanContext:
    """Execution context holding configuration, rate limits, sessions, and audit logger."""

    def __init__(
        self,
        target: str,
        rate_limit: float,
        test_app: bool = False,
        auth_token: Optional[str] = None,
        second_auth_token: Optional[str] = None,
    ) -> None:
        if not math.isfinite(rate_limit) or rate_limit <= 0:
            raise ValueError(f"rate_limit must be a finite positive number, got {rate_limit!r}")
        _url_origin(target)
        self.target = target.rstrip("/")
        self.interval = 1.0 / rate_limit
        self.last = 0.0
        self.test_app = test_app
        self.auth_token = auth_token
        self.second_auth_token = second_auth_token
        self.audit = AuditLogger()
        self.assessment_notes: List[Dict[str, str]] = []
        self.session = requests.Session()
        ua = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 "
            "(PySentra Security Scanner)"
        )
        self.session.headers.update({"User-Agent": ua})

    def request(self, method: str, url: str, module: str, **kwargs: Any) -> Any:
        """Issue a scope-restricted, rate-limited, and logged HTTP request."""
        if _url_origin(url) != _url_origin(self.target):
            raise ValueError(f"Out-of-scope request blocked for URL outside target origin: {redact_url(self.target)}")
        kwargs["allow_redirects"] = False
        kwargs["timeout"] = 8
        wait = self.interval - (time.monotonic() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.audit.log(method, url, module)
        self.last = time.monotonic()
        try:
            return self.session.request(method, url, **kwargs)
        except requests.RequestException as e:
            return FailedResponse(redact_text(str(e)))


def is_url(target: str) -> bool:
    """Check if the target string is a web URL."""
    return target.startswith("http://") or target.startswith("https://")


def _allocate_report_dir(base: Path) -> Path:
    """Atomically create a unique owner-private (0700) report directory."""
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    for _ in range(32):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        candidate = base / f"{stamp}-{secrets.token_hex(4)}"
        try:
            candidate.mkdir(mode=0o700, exist_ok=False)
            try:
                os.chmod(candidate, 0o700)
            except OSError:
                pass
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError("Could not allocate a unique report directory")


def run_scan(
    target: str,
    selected: Sequence[str],
    rate_limit: float = 5.0,
    test_app: bool = False,
    auth_token: Optional[str] = None,
    second_auth_token: Optional[str] = None,
    progress: Callable[[str], None] = lambda _: None,
    offline: bool = False,
) -> Tuple[List[Finding], Path, Dict[str, Any]]:
    """Execute selected security modules against target (web URL or local folder)."""
    audit_entries: List[Dict[str, Any]] = []
    assessment_notes: List[Dict[str, str]] = []
    dependency_status: Optional[Dict[str, Any]] = None
    findings: List[Finding] = []

    if is_url(target):
        scan_mode = "Web Application Assessment"
        active_modules = list(dict.fromkeys(selected))
        if not active_modules or any(name not in MODULES for name in active_modules):
            raise ValueError("Select at least one valid web scan module")
        ctx = ScanContext(target, rate_limit, test_app, auth_token, second_auth_token)
        try:
            for name in active_modules:
                progress(name)
                findings.extend(MODULES[name].run(ctx))
            if "api" in selected or "client" in selected:
                findings.extend(cors_checks.run(ctx))
        finally:
            ctx.session.close()
        audit_entries = ctx.audit.entries
        assessment_notes = ctx.assessment_notes
    else:
        # Universal local code scan mode
        scan_mode = "Static Code & Dependency Assessment"
        active_modules = ["secrets", "insecure_config", "static_injection", "dependency_osv"]
        dependency_status = {}
        findings = code_checks.run_local_scan(
            target, progress=progress, status_out=dependency_status, offline=offline
        )
        if dependency_status.get("status") in (
            "offline",
            "unavailable",
            "invalid_response",
            "incomplete",
            "unsupported_manifest",
        ):
            assessment_notes.append({
                "check": "dependency_osv",
                "status": str(dependency_status["status"]),
                "reason": (
                    f"checked={dependency_status.get('checked', 0)}, "
                    f"failed={dependency_status.get('failed', 0)}, "
                    f"invalid={dependency_status.get('invalid_responses', 0)}, "
                    f"unresolved={dependency_status.get('unresolved', 0)}"
                ),
            })
        audit_entries = [{
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": "STATIC_CODE_SCAN",
            "url": str(Path(target).resolve()),
            "module": "code_checks",
        }]

    report_dir = _allocate_report_dir(Path.cwd() / "pysentra-reports")
    data = write_report(
        report_dir,
        target,
        findings,
        audit_entries,
        scan_mode=scan_mode,
        active_modules=active_modules,
        assessment_notes=assessment_notes,
        dependency_status=dependency_status,
    )
    return findings, report_dir, data
