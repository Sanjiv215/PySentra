"""Redaction helpers to prevent secret leakage in evidence, reports, and logs."""

import json
import re
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "access_token",
    "auth_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "secret_key",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "session_token",
    "session_key",
    "x_api_key",
    "proxy_authorization",
    "sid",
    "cookie",
    "jwt",
    "code",
    "sig",
    "signature",
    "credential",
    "credentials",
})

_SENSITIVE_JSON_KEYS = frozenset({
    "password",
    "password_hash",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "auth_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "private_key",
    "authorization",
    "cookie",
    "set-cookie",
    "email",
    "ssn",
    "session",
    "sessionid",
    "session_token",
    "session_key",
    "x_api_key",
    "proxy_authorization",
    "sid",
    "jwt",
    "credential",
    "credentials",
})


def _canonical_key(key: str) -> str:
    """Normalize common camelCase, snake_case and kebab-case key spellings."""
    return key.lower().replace("_", "").replace("-", "")


_QUERY_KEY_FORMS = frozenset(_canonical_key(key) for key in _SENSITIVE_QUERY_KEYS)
_JSON_KEY_FORMS = frozenset(_canonical_key(key) for key in _SENSITIVE_JSON_KEYS)

_COOKIE_ATTRS = frozenset({
    "httponly",
    "secure",
    "samesite",
    "path",
    "domain",
    "expires",
    "max-age",
    "partitioned",
    "priority",
})

_PRIVATE_KEY_RE = re.compile(
    r"(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----).*?(-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)",
    re.DOTALL,
)
_AWS_KEY_RE = re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")
_GCP_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9_])")
_STRIPE_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])sk_(?:live|test)_[0-9A-Za-z]{16,}(?![A-Za-z0-9_])")
_GITHUB_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(Authorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([^\s'\",;]+)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)(?!\[REDACTED\])([^\s'\",;]+)")
_URI_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^:@/?#\s'\"<>]+)(?::[^@/?#\s'\"<>]*)?@")
_QUOTED_ASSIGN_RE = re.compile(
    r"""(?i)\b(api[_-]?key|apikey|auth[_-]?token|access[_-]?token|refresh[_-]?token|secret[_-]?key|"""
    r"""client[_-]?secret|private[_-]?key|password_hash|password|passwd|pwd|secret|token|email|ssn|"""
    r"""proxy[_-]?authorization|authorization|x[_-]?api[_-]?key|session[_-]?(?:token|key)|sid)"""
    r"""(\s*['"]?\s*[:=]\s*['"])([^'"]+)(['"])"""
)
_QUERY_SECRET_RE = re.compile(r"""([?&#]([A-Za-z0-9_%+.-]+)=)([^&\s'"#]+)""")
_SET_COOKIE_DICT_RE = re.compile(r"""(?i)(['"]set-cookie['"]\s*:\s*['"])([^'"]+)(['"])""")


def redact_url(url: str) -> str:
    """Redact userinfo and sensitive query parameter values from a URL."""
    if not url or not isinstance(url, str):
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return redact_text(url)

    if not parsed.scheme and not parsed.netloc and not parsed.query and not parsed.fragment:
        return url

    netloc = parsed.netloc
    if "@" in netloc:
        _, hostport = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{hostport}"

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, REDACTED if _canonical_key(k) in _QUERY_KEY_FORMS and v else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs, safe="[]")

    fragment = parsed.fragment
    # OAuth implicit-flow response parameters can be present in a URL fragment.
    if "=" in fragment:
        pairs = parse_qsl(fragment, keep_blank_values=True)
        if any(_canonical_key(k) in _QUERY_KEY_FORMS for k, _ in pairs):
            fragment = urlencode(
                [(k, REDACTED if _canonical_key(k) in _QUERY_KEY_FORMS and v else v) for k, v in pairs],
                safe="[]",
            )
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, fragment))


def redact_cookie_header(header_value: str) -> str:
    """Redact cookie values while preserving cookie names and security attributes."""
    if not header_value:
        return header_value
    # HTTP clients may combine multiple Set-Cookie header fields with commas.
    # A cookie-pair after a comma starts a new field, unlike the date comma
    # in an Expires attribute. Treat each new cookie's first pair as private.
    fields = re.split(r",(?=[ \t]*[!#$%&'*+\-.^_`|~0-9A-Za-z]+[ \t]*=)", header_value)
    cleaned_fields = []
    for field in fields:
        parts = [part.strip() for part in field.split(";") if part.strip()]
        out = []
        for idx, part in enumerate(parts):
            if "=" in part:
                name, _ = part.split("=", 1)
                name_clean = name.strip()
                if idx == 0 or name_clean.lower() not in _COOKIE_ATTRS:
                    out.append(f"{name_clean}={REDACTED}")
                else:
                    out.append(part)
            else:
                out.append(part)
        cleaned_fields.append("; ".join(out))
    return ", ".join(cleaned_fields)


def redact_env_text(text: str) -> str:
    """Redact values in .env-style KEY=VALUE lines while preserving key names."""
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            lines.append(line)
            continue
        key, _ = line.split("=", 1)
        lines.append(f"{key.strip()}={REDACTED}")
    return "\n".join(lines)


def redact_json_obj(obj: Any) -> Any:
    """Recursively redact values of sensitive keys in parsed JSON objects."""
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            key_str = str(k)
            if _canonical_key(key_str) == "setcookie" and isinstance(v, str):
                result[k] = redact_cookie_header(v)
            elif _canonical_key(key_str) in _JSON_KEY_FORMS:
                result[k] = REDACTED
            else:
                result[k] = redact_json_obj(v)
        return result
    if isinstance(obj, (list, tuple)):
        return [redact_json_obj(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def redact_api_body(text: str) -> str:
    """Redact sensitive values in API response text, preserving JSON structure and keys."""
    if not text:
        return text
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            return json.dumps(redact_json_obj(parsed), ensure_ascii=False)
        except ValueError:
            pass
    return redact_text(text)


def redact_text(text: str) -> str:
    """Redact known secret formats, credentials, and sensitive assignments from text."""
    if not text or not isinstance(text, str):
        return text

    out = _PRIVATE_KEY_RE.sub(
        lambda m: f"{m.group(1)}\n{REDACTED}\n{m.group(2)}" if m.group(2) else f"{m.group(1)}\n{REDACTED}",
        text,
    )
    # Header-form evidence may be plain text instead of a Python/JSON mapping.
    out = re.sub(
        r"(?im)^([ \t]*(?:Cookie|X-API-Key)[ \t]*:[ \t]*)[^\r\n]+",
        lambda m: f"{m.group(1)}{REDACTED}",
        out,
    )
    out = re.sub(
        r"""(?i)(['"]cookie['"]\s*:\s*['"])([^'"]+)(['"])""",
        lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}",
        out,
    )
    out = re.sub(
        r"(?im)^([ \t]*Set-Cookie[ \t]*:[ \t]*)([^\r\n]+)",
        lambda m: f"{m.group(1)}{redact_cookie_header(m.group(2))}",
        out,
    )
    out = _SET_COOKIE_DICT_RE.sub(lambda m: f"{m.group(1)}{redact_cookie_header(m.group(2))}{m.group(3)}", out)
    out = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    # Unknown authorization schemes and proxy authorization can also carry secrets.
    out = re.sub(
        r"(?im)^([ \t]*(?:Proxy-Authorization|Authorization)[ \t]*:[ \t]*)([^\r\n]+)",
        lambda m: m.group(0) if re.fullmatch(r"(?:Bearer|Basic|Token) \[REDACTED\]", m.group(2), re.I)
        else f"{m.group(1)}{REDACTED}",
        out,
    )
    out = _BEARER_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    out = _URI_CREDS_RE.sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
    out = _AWS_KEY_RE.sub(REDACTED, out)
    out = _GCP_KEY_RE.sub(REDACTED, out)
    out = _STRIPE_KEY_RE.sub(REDACTED, out)
    out = _GITHUB_TOKEN_RE.sub(REDACTED, out)
    out = _QUERY_SECRET_RE.sub(
        lambda m: (
            f"{m.group(1)}{REDACTED}"
            if _canonical_key(unquote_plus(m.group(2))) in _QUERY_KEY_FORMS else m.group(0)
        ),
        out,
    )
    out = _QUOTED_ASSIGN_RE.sub(
        lambda m: m.group(0) if m.group(3) == REDACTED else f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(4)}",
        out,
    )
    return out
