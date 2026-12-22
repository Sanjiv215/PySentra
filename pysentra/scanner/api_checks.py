"""API security checks."""

import json
from typing import Any, List, Set

from pysentra.redact import redact_api_body, redact_text
from pysentra.report.models import Finding

from .common import ContextProtocol, finding, get

_SENSITIVE_FIELD_KEYS = frozenset({
    "password_hash",
    "password",
    "passwd",
    "pwd",
    "email",
    "secret",
    "api_key",
    "access_token",
    "private_key",
    "ssn",
})


def _collect_sensitive_keys(obj: Any, found: Set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in _SENSITIVE_FIELD_KEYS and v not in (None, ""):
                found.add(key_lower)
            _collect_sensitive_keys(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_sensitive_keys(item, found)


def run(ctx: ContextProtocol) -> List[Finding]:
    """Execute API security checks."""
    out: List[Finding] = []
    r = get(ctx, "/api/v1/users", "api")
    r_text = getattr(r, "text", "")
    r_headers = getattr(r, "headers", {})
    if r.status_code == 200:
        content_type = str(r_headers.get("Content-Type", "")).split(";", 1)[0].strip().lower()
        parsed_json: Any = None
        is_valid_json = False
        if r_text.strip().startswith(("{", "[")) or content_type == "application/json":
            try:
                parsed_json = json.loads(r_text)
                is_valid_json = True
            except ValueError:
                is_valid_json = False

        if is_valid_json:
            matched_keys: Set[str] = set()
            _collect_sensitive_keys(parsed_json, matched_keys)
            if matched_keys:
                field_list = ", ".join(sorted(matched_keys))
                out.append(
                    finding(
                        "API Security",
                        "API exposes sensitive user fields",
                        f"The API JSON response exposes sensitive fields: {field_list}.",
                        "/api/v1/users",
                        "High",
                        "GET /api/v1/users HTTP/1.1",
                        redact_api_body(r_text)[:500],
                        "Return an allowlisted response schema; never return password hashes.",
                    )
                )

        rate_headers = ("ratelimit-limit", "ratelimit-remaining", "retry-after")
        has_rate_limit = any(h.lower().startswith("x-ratelimit") or h.lower() in rate_headers for h in r_headers.keys())
        if (content_type == "application/json" or is_valid_json) and not has_rate_limit:
            out.append(
                finding(
                    "API Security",
                    "API rate-limit headers absent",
                    "No RateLimit headers were observed on API response.",
                    "/api/v1/users",
                    "Low",
                    "GET /api/v1/users HTTP/1.1",
                    redact_text(str(dict(r_headers))),
                    "Apply request throttling and expose accurate limit headers.",
                )
            )
    for path in ("/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json"):
        get(ctx, path, "api")
    return out
