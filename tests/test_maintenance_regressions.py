"""Offline regression tests for maintenance fixes."""


def test_report_metadata_is_private(tmp_path):
    from pysentra.report.aggregator import write_report

    marker = "ghp_" + "F" * 36
    report = write_report(
        tmp_path, f"fixture/{marker}/app.py", [], [],
        scan_mode=f"Local {marker}", active_modules=[marker],
    )
    assert marker not in str(report)
    assert marker not in (tmp_path / "report.json").read_text()
    assert marker not in (tmp_path / "report.html").read_text()


def test_tuple_metadata_redaction():
    from pysentra.redact import redact_json_obj

    original = ({"password": "fixture-secret-value"}, "Bearer fixture-bearer-value")
    cleaned = redact_json_obj({"records": original})
    assert cleaned["records"] == [{"password": "[REDACTED]"}, "Bearer [REDACTED]"]
    assert original[0]["password"] == "fixture-secret-value"


def test_text_url_key_variants_are_redacted():
    from pysentra.redact import redact_text

    value = "fixture-private-value"
    text = f"redirect=https://example.test/callback#refreshToken={value}&next=done"
    assert redact_text(text) == "redirect=https://example.test/callback#refreshToken=[REDACTED]&next=done"
    assert value not in redact_text(f"request /?client-secret={value}")
    assert value not in redact_text(f"request /?access%5Ftoken={value}")
    assert redact_text("request /?displayName=Fixture") == "request /?displayName=Fixture"


def test_url_userinfo_is_not_exposed():
    from pysentra.redact import redact_text, redact_url

    raw = "https://fixture-user:fixture-password@example.test/"
    assert redact_url(raw) == "https://[REDACTED]@example.test/"
    assert redact_text(f"request {raw}") == "request https://[REDACTED]@example.test/"
    assert redact_url("https://fixture-user@example.test/") == "https://[REDACTED]@example.test/"


def test_invalid_programmatic_url_origin():
    import pytest

    from pysentra.cli import validate_target
    from pysentra.scanner.runner import ScanContext

    for target in ("https://example.test:0", "https://exam\nple.test/", "https://example.test/\t"):
        with pytest.raises(ValueError):
            ScanContext(target, 5.0)
        with pytest.raises(Exception):
            validate_target(target)


def test_request_safety_settings_are_enforced(monkeypatch):
    from pysentra.scanner.runner import ScanContext

    ctx = ScanContext("https://fixture.test", 1000.0)
    captured = {}

    def fake_request(method, url, **kwargs):
        captured.update(kwargs)
        return "fixture"

    monkeypatch.setattr(ctx.session, "request", fake_request)
    assert ctx.request("GET", ctx.target, "api", timeout=100, allow_redirects=True) == "fixture"
    assert captured == {"timeout": 8, "allow_redirects": False}


def test_module_selection_is_validated_and_unique(monkeypatch, tmp_path):
    import pytest

    from pysentra.scanner import runner

    invocations = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner.MODULES["auth"], "run", lambda ctx: invocations.append(ctx.target) or [])
    with pytest.raises(ValueError):
        runner.run_scan("https://fixture.test", ["unknown"])
    with pytest.raises(ValueError):
        runner.run_scan("https://fixture.test", [])
    _, _, report = runner.run_scan("https://fixture.test", ["auth", "auth"])
    assert invocations == ["https://fixture.test"]
    assert report["active_modules"] == ["auth"]


def test_osv_does_not_follow_redirects(monkeypatch):
    import requests

    from pysentra.scanner.code_checks import query_osv_batch

    def mock_post(self, url, **kwargs):
        assert url == "https://api.osv.dev/v1/query"
        assert kwargs["allow_redirects"] is False
        response = requests.Response()
        response.status_code = 302
        response.headers["Location"] = "https://other.test"
        return response

    monkeypatch.setattr(requests.Session, "post", mock_post)
    status = {}
    assert query_osv_batch([("fixture", "1.0", "PyPI", "requirements.txt")], status) == []
    assert status["status"] == "unavailable"


def test_osv_malformed_entry_is_reported_and_valid_entry_survives(monkeypatch):
    import json

    import requests

    from pysentra.scanner.code_checks import query_osv_batch

    def mock_post(self, url, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({
            "vulns": [
                {"id": "bad", "aliases": None},
                {"id": "bad2", "summary": 4},
                {"id": "GOOD-FIXTURE", "summary": "Fixture vulnerability", "aliases": []},
            ],
        }).encode()
        return response

    monkeypatch.setattr(requests.Session, "post", mock_post)
    status = {}
    result = query_osv_batch([("fixture", "1.0", "PyPI", "requirements.txt")], status)
    assert len(result) == 1
    assert "GOOD-FIXTURE" in result[0].title
    assert status["status"] == "incomplete"
    assert status["invalid_responses"] == 2


def test_run_scan_closes_session_on_module_error(monkeypatch, tmp_path):
    import pytest
    import requests

    from pysentra.scanner import runner

    closed = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(requests.Session, "close", lambda self: closed.append(self))

    def fail(ctx):
        raise RuntimeError("fixture failure")

    monkeypatch.setattr(runner.MODULES["auth"], "run", fail)
    with pytest.raises(RuntimeError, match="fixture failure"):
        runner.run_scan("https://fixture.test", ["auth"])
    assert len(closed) == 1
