"""Regression tests for local report privacy and rendering."""

from pathlib import Path

from pysentra.report.aggregator import write_report
from pysentra.report.models import Finding


def make_finding(**overrides: str) -> Finding:
    data = dict(
        title="Example finding", scope_area="Local", description="Evidence",
        affected_component="fixture.py", severity="High", cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        steps_to_reproduce=["Inspect fixture.py"], poc_request="Local scan",
        poc_response_snippet="Synthetic evidence", business_impact="Impact",
        remediation="Remediate",
    )
    data.update(overrides)
    return Finding(**data)


def test_standalone_report_escapes_untrusted_markup(tmp_path: Path) -> None:
    marker = '<img src="synthetic" alt="fixture">'
    finding = make_finding(description=marker, poc_response_snippet=marker)
    write_report(tmp_path, marker, [finding], [])
    html = (tmp_path / "report.html").read_text()
    assert marker not in html
    assert "&lt;img" in html


def test_report_redacts_all_finding_text_fields(tmp_path: Path) -> None:
    secret = "ghp_" + "A" * 36
    fields = {
        "title": secret, "scope_area": secret, "description": secret,
        "affected_component": secret, "business_impact": secret, "remediation": secret,
    }
    finding = make_finding(**fields)
    finding.steps_to_reproduce = [secret]
    report = write_report(tmp_path, "fixture", [finding], [])
    assert secret not in (tmp_path / "report.json").read_text()
    assert secret not in (tmp_path / "report.html").read_text()
    for field in fields:
        assert report["findings"][0][field] == "[REDACTED]"
    assert report["findings"][0]["steps_to_reproduce"] == ["[REDACTED]"]
    assert finding.title == secret  # Export must not mutate source findings.


def test_report_redacts_nested_metadata_without_mutating_inputs(tmp_path: Path) -> None:
    marker = "fixture-private-value"
    audit = [{"url": "https://example.test/", "details": {"password": marker}}]
    notes = [{"details": {"access_token": marker}}]
    dep = {"status": "offline", "checked": 0, "failed": 0, "unresolved": 0, "secret": marker}
    report = write_report(tmp_path, "fixture", [], audit, assessment_notes=notes, dependency_status=dep)
    assert report["audit_log"][0]["details"]["password"] == "[REDACTED]"
    assert report["assessment_notes"][0]["details"]["access_token"] == "[REDACTED]"
    assert report["dependency_status"]["secret"] == "[REDACTED]"
    assert marker not in (tmp_path / "report.json").read_text()
    assert audit[0]["details"]["password"] == marker


def test_redact_url_handles_token_bearing_fragments() -> None:
    from pysentra.redact import redact_url

    raw = "https://example.test/callback#access_token=synthetic-value&state=fixture"
    assert redact_url(raw) == "https://example.test/callback#access_token=[REDACTED]&state=fixture"
    assert redact_url("https://example.test/#section") == "https://example.test/#section"
    assert redact_url("https://example.test/#page=2") == "https://example.test/#page=2"


def test_redaction_normalizes_camel_and_hyphenated_key_names() -> None:
    from pysentra.redact import redact_api_body, redact_url

    assert "synthetic-value" not in redact_api_body('{"accessToken":"synthetic-value"}')
    assert "synthetic-value" not in redact_url("https://example.test/?client-secret=synthetic-value")
    assert "synthetic-value" not in redact_url("https://example.test/#refreshToken=synthetic-value")
    assert '"displayName": "Fixture"' in redact_api_body('{"displayName":"Fixture"}')


def test_programmatic_scope_guard_rejects_embedded_credentials() -> None:
    import pytest

    from pysentra.scanner.runner import ScanContext

    with pytest.raises(ValueError, match="Embedded URL credentials"):
        ScanContext("https://user:fixture@example.test", rate_limit=5)
    context = ScanContext("https://example.test/?token=synthetic-private-value", rate_limit=5)
    with pytest.raises(ValueError, match="Embedded URL credentials"):
        context.request("GET", "https://user:fixture@example.test/", "api")
    with pytest.raises(ValueError, match="Out-of-scope") as error:
        context.request("GET", "https://other.test/", "api")
    assert "synthetic-private-value" not in str(error.value)
