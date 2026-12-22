"""Input validation and data handling security checks."""

from typing import List
from urllib.parse import quote

from pysentra.report.models import Finding

from .common import ContextProtocol, finding, get


def run(ctx: ContextProtocol) -> List[Finding]:
    """Execute input validation and data handling checks."""
    out: List[Finding] = []
    probe = "pysentra<xss_probe>"
    r = get(ctx, "/search?q=" + quote(probe), "input")
    r_text = getattr(r, "text", "")
    r_headers = getattr(r, "headers", {})
    content_type = str(r_headers.get("Content-Type", "")).split(";", 1)[0].strip().lower()
    is_html_response = content_type in ("text/html", "application/xhtml+xml") or (
        not content_type and any(tag in r_text.lower() for tag in ("<html", "<body", "<p", "<div", "<h1"))
    )
    if r.status_code == 200 and is_html_response and probe in r_text:
        out.append(
            finding(
                "Input Validation & Data Handling",
                "Reflected input is not output-encoded",
                "Unencoded HTML probe was reflected in the search response, "
                "indicating missing contextual output encoding.",
                "/search",
                "Medium",
                "GET /search?q=" + probe + " HTTP/1.1",
                r_text[:500],
                "Contextually encode output and validate input; adopt a restrictive CSP.",
            )
        )
    r = get(ctx, "/api/v1/users?sort='", "input")
    sql_text = getattr(r, "text", "")
    signatures = ("sql", "sqlite", "syntax error", "operationalerror")
    if r.status_code in (200, 500) and any(s in sql_text.lower() for s in signatures):
        out.append(
            finding(
                "Input Validation & Data Handling",
                "SQL error detail exposed",
                "A benign quote probe elicited a database error signature.",
                "/api/v1/users",
                "Medium",
                "GET /api/v1/users?sort=' HTTP/1.1",
                sql_text[:500],
                "Use parameterized queries and generic error handling.",
            )
        )
    return out
