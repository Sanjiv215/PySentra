"""Report generation and aggregation for JSON and HTML formats."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Sequence, Union

from jinja2 import Environment, PackageLoader, select_autoescape

from pysentra.redact import redact_api_body, redact_json_obj, redact_text, redact_url
from pysentra.report.models import Finding


def _sanitize_finding(f: Finding) -> Dict[str, Any]:
    item: Dict[str, Any] = redact_json_obj(f.to_dict())
    item["poc_response_snippet"] = redact_api_body(f.poc_response_snippet)
    return item


def _sanitize_audit_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    cleaned: Dict[str, Any] = redact_json_obj(entry)
    if "url" in cleaned and isinstance(cleaned["url"], str):
        cleaned["url"] = redact_url(cleaned["url"])
    return cleaned


def _atomic_write_private(dest: Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=".tmp-", suffix=".pysentra")
    try:
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_report(
    directory: Union[Path, str],
    target: str,
    findings: Sequence[Finding],
    audit_entries: Sequence[Dict[str, Any]],
    scan_mode: Any = None,
    active_modules: Any = None,
    assessment_notes: Any = None,
    dependency_status: Any = None,
) -> Dict[str, Any]:
    """Write report.json and report.html under directory, returning the summary dict."""
    # Reject invalid findings before any existing report can be replaced.
    severities = ("Critical", "High", "Medium", "Low", "Info")
    for finding in findings:
        if finding.severity not in severities:
            raise ValueError("Assessment report finding severity is invalid.")
        score = finding.cvss_score
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0.0 <= score <= 10.0:
            raise ValueError("Assessment report finding CVSS score must be between 0 and 10.")

    target_dir = Path(directory)
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(target_dir, 0o700)
    except OSError:
        pass

    counts = {
        s: sum(1 for f in findings if f.severity == s)
        for s in severities
    }
    risk = (
        round(sum(f.cvss_score for f in findings) / len(findings), 1)
        if findings
        else 0.0
    )

    if scan_mode is None:
        scan_mode = "Web Application Assessment" if (
            target.startswith("http://") or target.startswith("https://")
        ) else "Static Code & Dependency Assessment"

    if active_modules is None:
        if "Static" in scan_mode:
            active_modules = ["secrets", "insecure_config", "static_injection", "dependency_osv"]
        else:
            active_modules = ["auth", "authz", "input", "api", "client", "tls", "storage"]

    if (
        not isinstance(active_modules, Sequence)
        or isinstance(active_modules, (str, bytes))
        or any(not isinstance(module, str) or not module.strip() for module in active_modules)
    ):
        raise ValueError("Assessment report active modules must be a sequence of non-empty names.")

    data: Dict[str, Any] = {
        "target": redact_text(redact_url(target)),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_mode": redact_json_obj(scan_mode),
        "active_modules": redact_json_obj(list(active_modules)),
        "weighted_risk_score": risk,
        "counts": counts,
        "findings": [_sanitize_finding(f) for f in findings],
        "audit_log": [_sanitize_audit_entry(e) for e in audit_entries],
        "assessment_notes": redact_json_obj(list(assessment_notes or [])),
    }
    if dependency_status is not None:
        data["dependency_status"] = redact_json_obj(dict(dependency_status))

    env = Environment(
        loader=PackageLoader("pysentra", "report/templates"),
        autoescape=select_autoescape(enabled_extensions=("html", "htm", "xml", "html.j2")),
    )
    template = env.get_template("report.html.j2")
    # Complete both serializations before replacing either existing report.
    # Rendering errors must not publish mismatched JSON and HTML snapshots.
    json_content = json.dumps(data, indent=2, allow_nan=False)
    html_content = template.render(**data)
    _atomic_write_private(target_dir / "report.json", json_content)
    _atomic_write_private(target_dir / "report.html", html_content)

    return data
