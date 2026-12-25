"""Synthetic privacy regressions for report handling."""

from pysentra.redact import redact_api_body, redact_cookie_header, redact_json_obj, redact_text, redact_url


def test_redact_structured_proxy_and_session_credentials() -> None:
    fixture = {"proxyAuthorization": "Custom fixture-proxy", "headers": {"X-API-Key": "fixture-api"},
               "sessionToken": "fixture-session", "session_key": "fixture-key", "sid": "fixture-id",
               "displayName": "Fixture"}
    expected = {"proxyAuthorization": "[REDACTED]", "headers": {"X-API-Key": "[REDACTED]"},
                "sessionToken": "[REDACTED]", "session_key": "[REDACTED]", "sid": "[REDACTED]",
                "displayName": "Fixture"}
    assert redact_json_obj(fixture) == expected
    assert redact_api_body('{"proxy-authorization":"Custom fixture-proxy"}') == (
        '{"proxy-authorization": "[REDACTED]"}'
    )
    assert fixture["sessionToken"] == "fixture-session"


def test_redact_proxy_and_session_credentials_in_url_and_text() -> None:
    url = "https://fixture.test/?sessionToken=fixture-session&x-api-key=fixture-api&label=demo"
    assert redact_url(url) == (
        "https://fixture.test/?sessionToken=[REDACTED]&x-api-key=[REDACTED]&label=demo"
    )
    evidence = "{'Proxy-Authorization': 'Custom fixture-proxy', 'sid': 'fixture-id'}"
    assert redact_text(evidence) == "{'Proxy-Authorization': '[REDACTED]', 'sid': '[REDACTED]'}"


def test_combined_set_cookie_fields_redact_each_cookie_and_keep_expires() -> None:
    fixture = ("sid=fixture-first; Expires=Wed, 21 Oct 2026 07:28:00 GMT, "
               "Path=fixture-second; Secure; SameSite=Lax")
    expected = ("sid=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT, "
                "Path=[REDACTED]; Secure; SameSite=Lax")
    assert redact_cookie_header(fixture) == expected
    assert redact_text(f"Set-Cookie: {fixture}") == f"Set-Cookie: {expected}"
    assert redact_json_obj({"Set-Cookie": fixture}) == {"Set-Cookie": expected}
    assert redact_cookie_header("; Path=fixture-first; Secure") == "Path=[REDACTED]; Secure"
