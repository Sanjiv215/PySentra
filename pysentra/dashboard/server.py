"""Local findings dashboard web application."""

import importlib.resources as pkg_resources
import json
import math
import socket
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, List, NoReturn, Tuple, Union

from flask import Flask, abort, jsonify, render_template, request, send_file

try:
    _templates_dir = str(pkg_resources.files("pysentra.dashboard").joinpath("templates"))
    _static_dir = str(pkg_resources.files("pysentra.dashboard").joinpath("static"))
except Exception:
    _templates_dir = str(Path(__file__).parent / "templates")
    _static_dir = str(Path(__file__).parent / "static")


_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def _reject_json_constant(_value: str) -> NoReturn:
    raise ValueError("Non-finite assessment report number.")


def _parse_finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite assessment report number.")
    return number


def _unique_json_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate assessment report object key.")
        result[key] = value
    return result


def _validate_report_summary(data: Dict[str, Any]) -> None:
    """Fail closed when findings and severity totals do not describe the same report."""
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Assessment report findings must be an array.")
    actual = dict.fromkeys(_SEVERITIES, 0)
    for finding in findings:
        if not isinstance(finding, dict) or not isinstance(finding.get("severity"), str):
            raise ValueError("Assessment report findings must contain valid severity values.")
        severity = finding["severity"]
        if severity not in actual:
            raise ValueError("Assessment report findings must contain valid severity values.")
        actual[severity] += 1

    counts = data.get("counts")
    if (
        not isinstance(counts, dict)
        or set(counts) != set(_SEVERITIES)
        or any(type(value) is not int or value < 0 for value in counts.values())
        or counts != actual
    ):
        raise ValueError("Assessment report counts must match the findings by severity.")


def create_app(report_dir: Union[Path, str]) -> Flask:
    """Create a Flask application for displaying scan results."""
    resolved_dir = Path(report_dir).resolve()
    report_file = resolved_dir / "report.json"
    if report_file.is_symlink():
        raise ValueError("Assessment report.json must not be a symbolic link.")
    if not report_file.is_file():
        raise FileNotFoundError("Assessment report.json is missing.")
    try:
        json_bytes = report_file.read_bytes()
        data: Dict[str, Any] = json.loads(
            json_bytes.decode("utf-8"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_unique_json_object,
        )
    except (UnicodeError, ValueError):
        raise ValueError("Assessment report.json is not valid JSON.") from None
    if not isinstance(data, dict):
        raise ValueError("Assessment report.json must contain an object.")
    _validate_report_summary(data)

    # Keep downloads on the same snapshot as the dashboard and API; never
    # reopen a path that could later point at a different or private file.
    html_file = resolved_dir / "report.html"
    html_bytes = None
    if not html_file.is_symlink() and html_file.is_file():
        try:
            html_bytes = html_file.read_bytes()
        except OSError:
            pass

    app = Flask(
        "pysentra.dashboard",
        template_folder=_templates_dir,
        static_folder=_static_dir,
    )

    @app.after_request
    def add_security_headers(response: Any) -> Any:
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index() -> str:
        return render_template("index.html", report=data)

    @app.get("/api/findings")
    def findings() -> Any:
        return jsonify(data)

    @app.get("/download/json")
    def json_download() -> Any:
        return send_file(
            BytesIO(json_bytes), mimetype="application/json", download_name="report.json", as_attachment=True,
        )

    @app.get("/download/html")
    def html_download() -> Any:
        as_attachment = request.args.get("download", "").lower() in ("1", "true", "yes")
        if html_bytes is None:
            abort(404)
        return send_file(
            BytesIO(html_bytes), mimetype="text/html", download_name="report.html", as_attachment=as_attachment,
        )

    return app


def find_free_port(host: str, starting_port: int) -> int:
    """Find the starting port if available, or the next available ephemeral port."""
    if not 1 <= starting_port <= 65535:
        raise ValueError("Starting port must be between 1 and 65535.")
    for p in range(starting_port, min(starting_port + 50, 65536)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((host, p))
                return p
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def serve(report_dir: Union[Path, str], port: int = 8765, host: str = "127.0.0.1") -> None:
    """Serve the dashboard web server bound strictly to the given host (default: 127.0.0.1)."""
    app = create_app(report_dir)
    app.run(host=host, port=port, debug=False, use_reloader=False)
