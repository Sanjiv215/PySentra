"""Synthetic privacy regressions for report handling."""

from pathlib import Path

import pytest

from pysentra.dashboard.server import create_app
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


def test_dashboard_downloads_stay_on_the_validated_snapshot(tmp_path: Path) -> None:
    report_json = tmp_path / "report.json"
    report_html = tmp_path / "report.html"
    from pysentra.report.aggregator import write_report

    original = write_report(tmp_path, "original", [], [])
    original_bytes = report_json.read_bytes()
    report_html.write_text("<p>original</p>", encoding="utf-8")
    app = create_app(tmp_path)
    write_report(tmp_path, "replacement", [], [])
    report_html.write_text("<p>replacement</p>", encoding="utf-8")
    with app.test_client() as client:
        assert client.get("/api/findings").json == original
        assert client.get("/download/json").data == original_bytes
        assert client.get("/download/html").data == b"<p>original</p>"


def test_dashboard_refuses_symlinked_report_files(tmp_path: Path) -> None:
    outside = tmp_path / "private-fixture.txt"
    outside.write_text('{"marker":"private-fixture"}', encoding="utf-8")
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    json_path = report_dir / "report.json"
    json_path.symlink_to(outside)
    with pytest.raises(ValueError, match="symbolic link"):
        create_app(report_dir)
    json_path.unlink()
    from pysentra.report.aggregator import write_report

    write_report(report_dir, "fixture", [], [])
    (report_dir / "report.html").unlink()
    original_bytes = json_path.read_bytes()
    (report_dir / "report.html").symlink_to(outside)
    with create_app(report_dir).test_client() as client:
        assert client.get("/download/html").status_code == 404
        assert client.get("/download/json").data == original_bytes


def test_plain_api_key_and_quoted_cookie_headers_are_private() -> None:
    fixture = "X-API-Key: fixture-api\nContent-Type: text/plain\n{'Cookie': 'fixture=fixture-cookie'}"
    cleaned = redact_text(fixture)
    assert cleaned == "X-API-Key: [REDACTED]\nContent-Type: text/plain\n{'Cookie': '[REDACTED]'}"
    assert redact_text("{'Set-Cookie': 'sid=fixture-cookie; Secure'}") == (
        "{'Set-Cookie': 'sid=[REDACTED]; Secure'}"
    )
