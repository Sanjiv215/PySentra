"""Privacy and report clarity regression tests using synthetic fixtures."""


def test_downloads_are_never_cached(tmp_path):
    from pysentra.dashboard.server import create_app
    from pysentra.report.aggregator import write_report

    write_report(tmp_path, "fixture", [], [])
    (tmp_path / "report.html").write_text("<p>synthetic</p>")
    with create_app(tmp_path).test_client() as client:
        for route in ("/download/json", "/download/html", "/download/html?download=1"):
            response = client.get(route)
            assert response.status_code == 200
            assert response.headers["Cache-Control"] == "no-store"



def test_audit_log_redacts_known_secrets_in_path_and_metadata():
    from pysentra.audit.logger import AuditLogger

    marker = "ghp_" + "Z" * 36
    logger = AuditLogger()
    logger.log("GET", f"https://fixture.test/{marker}", f"metadata {marker}")
    assert marker not in str(logger.entries)
    assert logger.entries[0]["method"] == "GET"
    assert logger.entries[0]["module"] == "metadata [REDACTED]"



def test_structured_session_and_credential_fields_are_redacted():
    from pysentra.redact import redact_json_obj

    data = {"sessionId": "fixture-private", "jwt": "fixture-private",
            "credentials": {"name": "fixture-private"}, "status": "ok"}
    assert redact_json_obj(data) == {"sessionId": "[REDACTED]", "jwt": "[REDACTED]",
                                    "credentials": "[REDACTED]", "status": "ok"}



def test_plain_cookie_headers_do_not_leak_values():
    from pysentra.redact import redact_text

    evidence = "Cookie: fixture=private-value; theme=private-theme\nSet-Cookie: sid=private-session; HttpOnly; Secure"
    cleaned = redact_text(evidence)
    assert "private-" not in cleaned
    assert "Cookie: [REDACTED]" in cleaned
    assert "Set-Cookie: sid=[REDACTED]; HttpOnly; Secure" in cleaned



def test_empty_assessments_do_not_imply_complete_coverage(tmp_path):
    from pysentra.dashboard.server import create_app
    from pysentra.report.aggregator import write_report

    write_report(tmp_path, "fixture", [], [], active_modules=[],
                 assessment_notes=[{"status": "skipped"}])
    with create_app(tmp_path).test_client() as client:
        page = client.get("/").get_data(as_text=True)
        script = client.get("/static/dashboard.js").get_data(as_text=True)
        assert "Not recorded" in page
        assert "1 note(s)" in page
        assert "Clean scan!" not in script
        assert "Check assessment coverage" in script
    assert "No findings recorded. Review assessment coverage" in (tmp_path / "report.html").read_text()



def test_free_text_url_userinfo_including_username_only_is_private():
    from pysentra.redact import redact_text

    assert redact_text("source https://fixture-private@example.test/path") == (
        "source https://[REDACTED]@example.test/path"
    )
    assert redact_text("source https://fixture-private:@example.test/path") == (
        "source https://[REDACTED]@example.test/path"
    )
    assert redact_text("source https://example.test/user@docs") == "source https://example.test/user@docs"



def test_other_authorization_schemes_and_proxy_credentials_are_private():
    from pysentra.redact import redact_text

    evidence = "Authorization: Custom private-fixture\nProxy-Authorization: Basic private-proxy"
    cleaned = redact_text(evidence)
    assert "private-" not in cleaned
    assert "Authorization: [REDACTED]" in cleaned
    assert "Proxy-Authorization:" in cleaned
    assert redact_text("Authorization: Bearer fixture-value") == "Authorization: Bearer [REDACTED]"



def test_dashboard_rejects_missing_or_invalid_reports(tmp_path):
    import pytest

    from pysentra.dashboard.server import create_app

    with pytest.raises(FileNotFoundError, match="report.json is missing"):
        create_app(tmp_path)
    report = tmp_path / "report.json"
    report.write_text("fixture-invalid")
    with pytest.raises(ValueError, match="not valid JSON"):
        create_app(tmp_path)
    report.write_text("[]")
    with pytest.raises(ValueError, match="must contain an object"):
        create_app(tmp_path)



def test_redaction_does_not_consume_neighbouring_headers_or_query_text():
    from pysentra.redact import redact_text

    text = "Cookie:\nContent-Type: text/plain\nhttps://fixture.test?contact=user@example.test"
    assert redact_text(text) == text
