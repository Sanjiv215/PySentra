"""Local findings dashboard web application."""

import importlib.resources as pkg_resources
import json
import socket
from pathlib import Path
from typing import Any, Dict, Union

from flask import Flask, jsonify, render_template, request, send_from_directory

try:
    _templates_dir = str(pkg_resources.files("pysentra.dashboard").joinpath("templates"))
    _static_dir = str(pkg_resources.files("pysentra.dashboard").joinpath("static"))
except Exception:
    _templates_dir = str(Path(__file__).parent / "templates")
    _static_dir = str(Path(__file__).parent / "static")


def create_app(report_dir: Union[Path, str]) -> Flask:
    """Create a Flask application for displaying scan results."""
    resolved_dir = Path(report_dir).resolve()
    report_file = resolved_dir / "report.json"
    if not report_file.is_file():
        raise FileNotFoundError("Assessment report.json is missing.")
    try:
        data: Dict[str, Any] = json.loads(report_file.read_text(encoding="utf-8"))
    except (UnicodeError, ValueError):
        raise ValueError("Assessment report.json is not valid JSON.") from None
    if not isinstance(data, dict):
        raise ValueError("Assessment report.json must contain an object.")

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
        return send_from_directory(resolved_dir, "report.json", as_attachment=True)

    @app.get("/download/html")
    def html_download() -> Any:
        as_attachment = request.args.get("download", "").lower() in ("1", "true", "yes")
        return send_from_directory(resolved_dir, "report.html", as_attachment=as_attachment)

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
