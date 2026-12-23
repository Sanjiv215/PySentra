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
