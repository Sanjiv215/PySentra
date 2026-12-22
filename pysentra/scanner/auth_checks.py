"""Authentication and session management security checks."""

import re
from typing import Any, List

from pysentra.redact import redact_cookie_header
from pysentra.report.models import Finding

from .common import ContextProtocol, finding, get

_MULTI_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)")


def _get_set_cookie_headers(resp: Any) -> List[str]:
    raw = getattr(resp, "raw", None)
    raw_headers = getattr(raw, "headers", None) if raw is not None else None
    if raw_headers is not None:
        if hasattr(raw_headers, "getlist"):
            values = raw_headers.getlist("Set-Cookie")
            if values:
                return [str(v) for v in values]
        if hasattr(raw_headers, "get_all"):
            values = raw_headers.get_all("Set-Cookie")
            if values:
                return [str(v) for v in values]
    header = getattr(resp, "headers", {}).get("Set-Cookie")
    if not header:
        return []
    return [c.strip() for c in _MULTI_COOKIE_SPLIT_RE.split(str(header)) if c.strip()]


def _missing_cookie_attrs(cookie_header: str) -> List[str]:
    parts = [p.strip() for p in cookie_header.split(";") if p.strip()]
    attrs = parts[1:]  # skip name=value pair
    has_httponly = any(a.lower() == "httponly" for a in attrs)
    has_secure = any(a.lower() == "secure" for a in attrs)
    has_samesite = any(
        "=" in a
        and a.split("=", 1)[0].strip().lower() == "samesite"
        and a.split("=", 1)[1].strip().lower() in ("strict", "lax", "none")
        for a in attrs
    )
    missing: List[str] = []
    if not has_httponly:
        missing.append("HttpOnly")
    if not has_secure:
        missing.append("Secure")
    if not has_samesite:
        missing.append("SameSite")
    return missing


def run(ctx: ContextProtocol) -> List[Finding]:
    """Execute authentication and session management checks."""
    out: List[Finding] = []
    r = get(ctx, "/", "auth")
    if r.status_code == 200:
        for cookie in _get_set_cookie_headers(r):
            missing = _missing_cookie_attrs(cookie)
            if missing:
                out.append(
                    finding(
                        "Authentication & Session Management",
                        "Session cookie missing security attributes",
                        "The session cookie lacks: " + ", ".join(missing),
                        "/",
                        "Medium",
                        "GET / HTTP/1.1",
                        redact_cookie_header(cookie),
                        "Set HttpOnly, Secure, and an appropriate SameSite value on session cookies.",
                    )
                )
    login = get(ctx, "/login", "auth")
    if login.status_code == 200:
        form = getattr(login, "text", "")
        if "<form" in form.lower() or "password" in form.lower():
            if "csrf" not in form.lower() and "token" not in form.lower():
                out.append(
                    finding(
                        "Authentication & Session Management",
                        "Login form lacks visible CSRF token",
                        "The login form did not expose a CSRF token.",
                        "/login",
                        "Medium",
                        "GET /login HTTP/1.1",
                        form[:500],
                        "Use a server-validated CSRF token and SameSite cookies.",
                    )
                )
    return out
