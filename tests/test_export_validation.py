"""Guard against inconsistent or invalid serialized reports."""

import json
from pathlib import Path

import pytest

from pysentra.dashboard.server import create_app
from pysentra.report.aggregator import write_report
from pysentra.report.models import Finding


def _finding(severity: str = "High", score: float = 7.5) -> Finding:
    return Finding(
        title="Fixture", scope_area="Local", description="Fixture description",
        affected_component="fixture.py", severity=severity, cvss_score=score,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        steps_to_reproduce=["Inspect fixture"], poc_request="Fixture",
        poc_response_snippet="Fixture evidence", business_impact="Fixture impact",
        remediation="Fixture remediation",
    )


@pytest.mark.parametrize("severity,score", [
    ("Unknown", 7.5), ("High", float("nan")), ("High", float("inf")),
    ("High", -0.1), ("High", 10.1),
])
def test_invalid_finding_preserves_existing_report_pair(tmp_path: Path, severity: str, score: float) -> None:
    write_report(tmp_path, "original", [_finding()], [])
    existing = [(tmp_path / name).read_bytes() for name in ("report.json", "report.html")]
    with pytest.raises(ValueError, match="severity|score"):
        write_report(tmp_path, "replacement", [_finding(severity, score)], [])
    assert [(tmp_path / name).read_bytes() for name in ("report.json", "report.html")] == existing


def test_nonfinite_metadata_cannot_publish_invalid_json(tmp_path: Path) -> None:
    write_report(tmp_path, "original", [], [])
    existing = [(tmp_path / name).read_bytes() for name in ("report.json", "report.html")]
    with pytest.raises(ValueError):
        write_report(tmp_path, "replacement", [], [], dependency_status={"fixture": float("nan")})
    assert [(tmp_path / name).read_bytes() for name in ("report.json", "report.html")] == existing


def test_valid_report_remains_readable_by_dashboard(tmp_path: Path) -> None:
    expected = write_report(tmp_path, "fixture", [_finding("Info", 0.0), _finding("Critical", 10.0)], [])
    response = create_app(tmp_path).test_client().get("/api/findings")
    assert response.status_code == 200
    assert response.get_json() == expected
    assert json.loads((tmp_path / "report.json").read_bytes()) == expected
    assert expected["weighted_risk_score"] == 5.0


@pytest.mark.parametrize("modules", [
    "local", b"local", {"local": True}, ["local", None], [""], ["   "],
])
def test_invalid_active_modules_preserve_existing_report(tmp_path: Path, modules) -> None:
    write_report(tmp_path, "original", [], [])
    names = ("report.json", "report.html")
    existing = [(tmp_path / name).read_bytes() for name in names]
    with pytest.raises(ValueError, match="active modules"):
        write_report(tmp_path, "replacement", [], [], active_modules=modules)
    assert [(tmp_path / name).read_bytes() for name in names] == existing


def test_active_module_sequence_retains_order(tmp_path: Path) -> None:
    report = write_report(tmp_path, "fixture", [], [], active_modules=("first", "second"))
    assert report["active_modules"] == ["first", "second"]
