"""Input validation and data handling security checks."""

import re
from typing import List
from urllib.parse import quote

from pysentra.report.models import Finding

from .common import ContextProtocol, finding, get

_SQL_ERROR_PATTERNS = (
    re.compile(r"sqlite3\.operationalerror", re.I),
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"sqlstate\[", re.I),
    re.compile(r"syntax error at or near", re.I),
    re.compile(r"unterminated quoted string", re.I),
    re.compile(r"""near\s+["'].*["']:\s+syntax error""", re.I),
    re.compile(r"\bora-\d{5}\b", re.I),
    re.compile(r"pg_query\(", re.I),
    re.compile(r"psycopg2\.errors", re.I),
    re.compile(r"odbc sql server driver", re.I),
    re.compile(r"mysql error", re.I),
)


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
    baseline = get(ctx, "/api/v1/users", "input")
    baseline_text = getattr(baseline, "text", "")
    r = get(ctx, "/api/v1/users?sort='", "input")
    sql_text = getattr(r, "text", "")
    new_sql_error = any(
        pat.search(sql_text) and not pat.search(baseline_text)
        for pat in _SQL_ERROR_PATTERNS
    )
    if r.status_code in (200, 500) and new_sql_error:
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
