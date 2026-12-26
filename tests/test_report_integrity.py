"""Regression tests for local report integrity using non-sensitive fixtures."""

import json
from pathlib import Path

import pytest

from pysentra.dashboard.server import create_app
from pysentra.report.aggregator import write_report

_EMPTY_COUNTS = dict.fromkeys(("Critical", "High", "Medium", "Low", "Info"), 0)


@pytest.mark.parametrize("bad_counts", [
    None, {"Critical": 0}, {**_EMPTY_COUNTS, "Critical": -1},
    {**_EMPTY_COUNTS, "Critical": "0"}, {**_EMPTY_COUNTS, "Critical": False},
    {**_EMPTY_COUNTS, "Unknown": 0},
])
def test_dashboard_rejects_incomplete_or_invalid_summary(tmp_path: Path, bad_counts) -> None:
    report = {"target": "fixture", "findings": [], "counts": bad_counts}
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="counts"):
        create_app(tmp_path)


def test_dashboard_rejects_summary_disagreeing_with_findings(tmp_path: Path) -> None:
    report = write_report(tmp_path, "fixture", [], [])
    report["counts"]["High"] = 1
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="counts"):
        create_app(tmp_path)


def test_dashboard_rejects_missing_or_invalid_findings(tmp_path: Path) -> None:
    report = write_report(tmp_path, "fixture", [], [])
    for findings in (None, {}, [None], [{"severity": "Unknown"}]):
        report["findings"] = findings
        (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
        with pytest.raises(ValueError, match="findings"):
            create_app(tmp_path)



def test_render_failure_leaves_existing_report_pair_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pysentra.report import aggregator

    write_report(tmp_path, "original-fixture", [], [])
    before_json = (tmp_path / "report.json").read_bytes()
    before_html = (tmp_path / "report.html").read_bytes()

    class FailedTemplate:
        def render(self, **kwargs):
            raise RuntimeError("fixture render failure")

    monkeypatch.setattr(aggregator.Environment, "get_template", lambda *_args: FailedTemplate())
    with pytest.raises(RuntimeError, match="fixture render failure"):
        write_report(tmp_path, "replacement-fixture", [], [])
    assert (tmp_path / "report.json").read_bytes() == before_json
    assert (tmp_path / "report.html").read_bytes() == before_html
