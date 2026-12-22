"""Regression tests for PySentra security audit remediation (#1-#19)."""

import json
from pathlib import Path
from typing import Any, Dict, Optional

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from pysentra.audit.logger import AuditLogger
from pysentra.report.aggregator import write_report
from pysentra.report.models import Finding
from pysentra.scanner import (
    api_checks,
    auth_checks,
    client_side_checks,
    code_checks,
    storage_privacy_checks,
)


def _make_response(
    body: str,
    status: int = 200,
    headers: Optional[Dict[str, str]] = None,
    url: str = "http://demo.local",
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp._content = body.encode("utf-8")
    resp.headers = CaseInsensitiveDict(headers or {})
    resp.url = url
    return resp


# ---------------------------------------------------------------------------
# #1 Secret redaction across local/dynamic evidence, JSON/HTML, API, audit log
# ---------------------------------------------------------------------------

def test_01_local_code_redacts_secret_values_and_preserves_metadata(tmp_path: Path) -> None:
    aws_val = "AKIA" + "Z9X8C7V6B5N4M3L2"
    stripe_val = "sk_" + "live_" + "AbCdEfGhIjKlMnOpQrStUvWx"
    db_pass = "Sup3rS3cretDbPass!"
    api_val = "tok_" + "9876543210fedcba987654"
    pem_body = "MIIEowIBAAKCAQEAtestmaterial123456"

    src = tmp_path / "config.py"
    src.write_text(
        f'AWS_KEY = "{aws_val}"\n'
        f'STRIPE_KEY = "{stripe_val}"\n'
        f'DB_URL = "postgres://admin:{db_pass}@db.internal:5432/app"\n'
        f'API_TOKEN = "{api_val}"\n'
        f'KEY_PEM = """-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----"""\n',
        encoding="utf-8",
    )

    findings = code_checks.run_local_scan(str(tmp_path))
    combined = "\n".join(f.poc_response_snippet + "\n" + f.description for f in findings)

    for secret in (aws_val, stripe_val, db_pass, api_val, pem_body):
        assert secret not in combined, f"Secret leaked in finding output: {secret[:6]}..."
    assert "[REDACTED]" in combined
    assert any("AWS Access Key ID" in f.title for f in findings)
    assert any("config.py:" in f.affected_component for f in findings)


def test_01_dynamic_checks_redact_secrets_in_evidence_and_reports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cookie_val = "sess_ultra_secret_value_998877"
    env_secret = "env_ultra_secret_value_112233"
    js_secret = "js_ultra_secret_value_445566"
    pw_hash = "sha256$very_sensitive_hash_value_5544"
    user_email = "alice.private@example.test"
    query_token = "qtok_" + "ultra_" + "secret_776655"

    class Ctx:
        target = "http://demo.local"
        test_app = False
        auth_token = None
        second_auth_token = None

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            if url.endswith("/"):
                return _make_response("<h1>ok</h1>", 200, {"Set-Cookie": f"session={cookie_val}; Path=/"})
            if url.endswith("/.env"):
                return _make_response(f"SECRET_KEY={env_secret}\nDATABASE_URL=sqlite:///local.db\n", 200)
            if url.endswith("/static/app.js"):
                return _make_response(
                    f'const api_key = "{js_secret}";\n',
                    200,
                    {"Content-Type": "application/javascript"},
                )
            if url.endswith("/api/v1/users"):
                return _make_response(
                    json.dumps([{"id": 1, "email": user_email, "password_hash": pw_hash}]),
                    200,
                    {"Content-Type": "application/json"},
                )
            return _make_response("not found", 404)

    ctx = Ctx()
    all_findings = []
    all_findings.extend(auth_checks.run(ctx))
    all_findings.extend(storage_privacy_checks.run(ctx))
    all_findings.extend(client_side_checks.run(ctx))
    all_findings.extend(api_checks.run(ctx))

    assert len(all_findings) >= 4
    logger = AuditLogger()
    logger.log("GET", f"http://demo.local/callback?access_token={query_token}&page=1", "auth")
    assert query_token not in logger.entries[0]["url"]
    assert "access_token=" in logger.entries[0]["url"]
    assert "page=1" in logger.entries[0]["url"]

    data = write_report(tmp_path / "rep", "http://demo.local", all_findings, logger.entries)
    report_json = (tmp_path / "rep" / "report.json").read_text(encoding="utf-8")
    report_html = (tmp_path / "rep" / "report.html").read_text(encoding="utf-8")

    for secret in (cookie_val, env_secret, js_secret, pw_hash, user_email, query_token):
        assert secret not in report_json, f"Secret leaked in report.json: {secret}"
        assert secret not in report_html, f"Secret leaked in report.html: {secret}"

    # Useful metadata must remain
    assert "session=[REDACTED]" in report_json
    assert "SECRET_KEY=[REDACTED]" in report_json
    assert "password_hash" in report_json
    assert "email" in report_json
    assert data["audit_log"][0]["method"] == "GET"


def test_01_write_report_redacts_preexisting_finding_and_audit_secrets(tmp_path: Path) -> None:
    raw_token = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    f = Finding(
        title="Hardcoded Secret / API Token",
        scope_area="Source Code Security & Secrets",
        description="Potential hardcoded token.",
        affected_component="app.py:1",
        severity="High",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        steps_to_reproduce=["Inspect app.py:1"],
        poc_request=f"GET /api?api_key={raw_token} HTTP/1.1\nAuthorization: Bearer {raw_token}",
        poc_response_snippet=f'api_key = "{raw_token}"',
        business_impact="Exposure.",
        remediation="Rotate.",
    )
    audit_entry = {
        "timestamp": "2026-01-01T00:00:00Z",
        "method": "GET",
        "url": f"http://demo.local/?token={raw_token}",
        "module": "api",
    }
    data = write_report(
        tmp_path,
        "http://user:s3cr3tpass@demo.local/?token=" + raw_token,
        [f],
        [audit_entry],
    )
    raw_json = (tmp_path / "report.json").read_text(encoding="utf-8")
    raw_html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert raw_token not in raw_json
    assert raw_token not in raw_html
    assert "s3cr3tpass" not in raw_json
    assert "s3cr3tpass" not in raw_html
    assert "[REDACTED]" in data["target"]
    assert "[REDACTED]" in data["findings"][0]["poc_request"]
    assert "[REDACTED]" in data["findings"][0]["poc_response_snippet"]


# ---------------------------------------------------------------------------
# #2 Offline dashboard: no runtime external scripts/fonts/CDNs
# ---------------------------------------------------------------------------

def test_02_dashboard_uses_no_external_scripts_or_fonts(tmp_path: Path) -> None:
    from pysentra.dashboard.server import create_app

    report = {
        "target": "/tmp/offline-project",
        "timestamp": "2026-12-22T00:00:00Z",
        "weighted_risk_score": 5.0,
        "counts": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
        "findings": [],
        "audit_log": [],
    }
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "report.html").write_text("<h1>ok</h1>", encoding="utf-8")

    client = create_app(tmp_path).test_client()
    html = client.get("/").get_data(as_text=True)
    css = client.get("/static/dashboard.css").get_data(as_text=True)
    js = client.get("/static/dashboard.js").get_data(as_text=True)

    for marker in ("fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net", "https://", "http://"):
        assert marker not in html.lower(), f"External reference {marker!r} found in dashboard HTML"
    for marker in ("fonts.googleapis.com", "fonts.gstatic.com", "https://", "http://"):
        assert marker not in css.lower(), f"External reference {marker!r} found in dashboard CSS"
    assert "chart.js" not in html.lower()
    assert "svg" in js.lower() or "chart" in js.lower()


# ---------------------------------------------------------------------------
# #3 IDOR assessment requires distinct identities, verified ownership, proof
# ---------------------------------------------------------------------------

def test_03_idor_skips_or_inconclusive_without_distinct_identities_and_proof() -> None:
    from pysentra.scanner import authz_checks

    class StubCtx:
        def __init__(self, tok_a: Optional[str], tok_b: Optional[str], responses: Dict[str, requests.Response]) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = tok_a
            self.second_auth_token = tok_b
            self.responses = responses
            self.assessment_notes: list[Dict[str, str]] = []

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            headers = kwargs.get("headers") or {}
            auth = headers.get("Authorization", "")
            key = f"{url}|{auth}"
            return self.responses.get(key, _make_response("not found", 404))

    # Case A: missing second token -> skipped, no IDOR finding
    ctx_missing = StubCtx("tok-a", None, {})
    assert not any("IDOR" in f.title for f in authz_checks.run(ctx_missing))
    assert any(n["check"] == "idor" and n["status"] == "skipped" for n in ctx_missing.assessment_notes)

    # Case B: identical tokens -> inconclusive, no IDOR finding
    ctx_same = StubCtx("tok-a", "tok-a", {})
    assert not any("IDOR" in f.title for f in authz_checks.run(ctx_same))
    assert any(n["check"] == "idor" and n["status"] == "inconclusive" for n in ctx_same.assessment_notes)

    # Case C: unauthenticated 200 -> not proven IDOR
    base = "http://demo.local/api/order/2"
    ctx_unauth = StubCtx("tok-a", "tok-b", {
        f"{base}|": _make_response('{"id": 2, "owner_id": 2}', 200, {"Content-Type": "application/json"}),
        f"{base}|Bearer tok-a": _make_response('{"id": 2, "owner_id": 2}', 200, {"Content-Type": "application/json"}),
        f"{base}|Bearer tok-b": _make_response('{"id": 2, "owner_id": 2}', 200, {"Content-Type": "application/json"}),
    })
    assert not any("IDOR" in f.title for f in authz_checks.run(ctx_unauth))
    assert any(n["check"] == "idor" and n["status"] == "inconclusive" for n in ctx_unauth.assessment_notes)

    # Case D: missing ownership verification on /api/order/1 -> inconclusive, no IDOR finding
    ctx_no_proof = StubCtx("tok-a", "tok-b", {
        f"{base}|": _make_response("unauthorized", 401),
        f"{base}|Bearer tok-a": _make_response('{"id": 2, "owner_id": 2}', 200, {"Content-Type": "application/json"}),
        f"{base}|Bearer tok-b": _make_response('{"id": 2, "owner_id": 2}', 200, {"Content-Type": "application/json"}),
    })
    assert not any("IDOR" in f.title for f in authz_checks.run(ctx_no_proof))
    assert any(n["check"] == "idor" and n["status"] == "inconclusive" for n in ctx_no_proof.assessment_notes)

    # Case E: distinct verified identities (owner 1 vs owner 2) and unauth blocked -> confirmed IDOR
    ctx_proven = StubCtx("tok-a", "tok-b", {
        f"{base}|": _make_response("unauthorized", 401),
        "http://demo.local/api/order/1|Bearer tok-a": _make_response(
            '{"id": 1, "owner_id": 1, "email": "a@example.test"}', 200, {"Content-Type": "application/json"}
        ),
        f"{base}|Bearer tok-b": _make_response(
            '{"id": 2, "owner_id": 2, "email": "b@example.test"}', 200, {"Content-Type": "application/json"}
        ),
        f"{base}|Bearer tok-a": _make_response(
            '{"id": 2, "owner_id": 2, "email": "b@example.test"}', 200, {"Content-Type": "application/json"}
        ),
    })
    findings = authz_checks.run(ctx_proven)
    idor_findings = [f for f in findings if "IDOR" in f.title]
    assert len(idor_findings) == 1
    assert "tok-a" not in idor_findings[0].poc_request
    assert "tok-b" not in idor_findings[0].poc_request
    assert any(n["check"] == "idor" and n["status"] == "vulnerable" for n in ctx_proven.assessment_notes)


# ---------------------------------------------------------------------------
# #4 Placeholder heuristics must not suppress valid secrets via unrelated line text
# ---------------------------------------------------------------------------

def test_04_placeholder_heuristic_does_not_suppress_real_secrets(tmp_path: Path) -> None:
    real_api = "rk_" + "9876543210" + "zyxwvutsrq"
    real_pw = "Pr0dPass!9876"
    real_db_pw = "DbProd!4321"
    real_gcp = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"

    src = tmp_path / "settings.py"
    src.write_text(
        f'api_key = "{real_api}"  # TODO: move to vault later\n'
        f'password = "{real_pw}"  # sample config note\n'
        f'db = "postgres://app:{real_db_pw}@db.example.internal:5432/main"\n'
        f'gcp_key = "{real_gcp}"  # example comment\n'
        'placeholder_key = "your_api_key_here_placeholder"\n'
        'env_key = os.getenv("API_KEY")\n',
        encoding="utf-8",
    )

    findings = code_checks.run_local_scan(str(tmp_path))
    by_line = {f.affected_component.split(":")[-1]: f for f in findings}

    assert "1" in by_line, "Real api_key with TODO comment was wrongly suppressed"
    assert "2" in by_line, "Real password with sample comment was wrongly suppressed"
    assert "3" in by_line, "Real DB URI on example hostname was wrongly suppressed"
    assert "4" in by_line, "Real GCP API key with example comment was wrongly suppressed"
    assert "5" not in by_line, "Actual placeholder value should still be skipped"
    assert "6" not in by_line, "os.getenv lookup should not be flagged"

    # Also verify none of the real values leaked
    combined = "\n".join(f.poc_response_snippet for f in findings)
    for secret in (real_api, real_pw, real_db_pw, real_gcp):
        assert secret not in combined


# ---------------------------------------------------------------------------
# #5 Authorization confirmation, target scope restriction & redirect blocking
# ---------------------------------------------------------------------------

def test_05_scope_restriction_blocks_cross_origin_and_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    from pysentra.cli import main, validate_target
    from pysentra.scanner.common import get
    from pysentra.scanner.runner import ScanContext

    # Reject URLs with embedded credentials or empty hostname
    with pytest.raises(Exception):
        validate_target("http://user:pass@demo.local/")
    with pytest.raises(Exception):
        validate_target("http://:8080/")

    # Block non-authorized execution when stdin is denied/empty
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    with pytest.raises(SystemExit) as exc:
        main(["scan", "http://demo.local", "--no-open"])
    assert exc.value.code != 0

    # Block cross-origin requests and protocol-relative escapes
    called = []

    def fake_request(_self: Any, method: str, url: str, **kwargs: Any) -> requests.Response:
        called.append((url, kwargs.get("allow_redirects")))
        return _make_response("ok", 200)

    monkeypatch.setattr(requests.Session, "request", fake_request)
    ctx = ScanContext("http://demo.local:8000", rate_limit=1000.0)

    with pytest.raises(ValueError, match="Out-of-scope"):
        ctx.request("GET", "http://evil.local:8000/api", "api")
    with pytest.raises(ValueError, match="Out-of-scope"):
        ctx.request("GET", "https://demo.local:8000/api", "api")
    with pytest.raises(ValueError, match="Out-of-scope"):
        ctx.request("GET", "http://demo.local:9000/api", "api")
    with pytest.raises(ValueError, match="Out-of-scope"):
        get(ctx, "//evil.local/steal", "api")

    # Even if caller passes allow_redirects=True, redirects stay disabled
    ctx.request("GET", "http://demo.local:8000/ok", "api", allow_redirects=True)
    assert called == [("http://demo.local:8000/ok", False)]


# ---------------------------------------------------------------------------
# #6 Distinguish OSV unavailability, invalid responses, unsupported manifests
# ---------------------------------------------------------------------------

def test_06_osv_statuses_distinguish_unavailable_invalid_unsupported_and_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pysentra.scanner.runner import run_scan

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("urllib3==1.26.4\n", encoding="utf-8")

    # 1. OSV network error -> unavailable (NOT clean)
    def fail_post(_self: Any, _url: str, **_kwargs: Any) -> Any:
        raise requests.ConnectionError("network down")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(requests.Session, "post", fail_post)
    _, _, report_unavail = run_scan(str(proj), [], 5.0)
    assert report_unavail["dependency_status"]["status"] == "unavailable"
    assert report_unavail["dependency_status"]["failed"] == 1

    # 2. OSV invalid JSON / malformed response -> invalid_response (NOT clean)
    def invalid_post(_self: Any, _url: str, **_kwargs: Any) -> requests.Response:
        return _make_response('{"vulns": "not-a-list"}', 200, {"Content-Type": "application/json"})

    monkeypatch.setattr(requests.Session, "post", invalid_post)
    _, _, report_invalid = run_scan(str(proj), [], 5.0)
    assert report_invalid["dependency_status"]["status"] == "invalid_response"
    assert report_invalid["dependency_status"]["invalid_responses"] == 1

    # 3. OSV clean 200 -> clean
    def clean_post(_self: Any, _url: str, **_kwargs: Any) -> requests.Response:
        return _make_response('{"vulns": []}', 200, {"Content-Type": "application/json"})

    monkeypatch.setattr(requests.Session, "post", clean_post)
    _, _, report_clean = run_scan(str(proj), [], 5.0)
    assert report_clean["dependency_status"]["status"] == "clean"
    assert report_clean["dependency_status"]["checked"] == 1

    # 4. Unsupported manifest -> unsupported_manifest
    unsupported = tmp_path / "rust_proj"
    unsupported.mkdir()
    (unsupported / "Cargo.toml").write_text('[package]\nname="demo"\n', encoding="utf-8")
    _, _, report_unsup = run_scan(str(unsupported), [], 5.0)
    assert report_unsup["dependency_status"]["status"] == "unsupported_manifest"
    assert "Cargo.toml" in report_unsup["dependency_status"]["unsupported_manifests"]


# ---------------------------------------------------------------------------
# #7 Python dependency resolution: exact versions, extras, PEP 440, lockfiles
# ---------------------------------------------------------------------------

def test_07_python_version_resolution_and_lockfiles(tmp_path: Path) -> None:
    from pysentra.scanner.code_checks import parse_manifests

    req = tmp_path / "requirements.txt"
    req.write_text(
        "requests[security,socks]==2.31.0  # pinned\n"
        "Django==4.2.0rc1; python_version >= '3.9'\n"
        "torch==2.1.0+cpu\n"
        "flask>=3.0.0\n"
        "pydantic~=2.5.0\n"
        "urllib3>=1.26,<2.0\n"
        "click===8.1.7\n",
        encoding="utf-8",
    )
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[project]\n"
        'name = "demo"\n'
        "dependencies = [\n"
        '  "jinja2==3.1.2",\n'
        '  "werkzeug>=2.3.0",\n'
        "]\n",
        encoding="utf-8",
    )
    poetry = tmp_path / "poetry.lock"
    poetry.write_text(
        "[[package]]\n"
        'name = "certifi"\n'
        'version = "2023.7.22"\n',
        encoding="utf-8",
    )
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        "[[package]]\n"
        'name = "idna"\n'
        'version = "3.4"\n',
        encoding="utf-8",
    )
    pipfile_lock = tmp_path / "Pipfile.lock"
    pipfile_lock.write_text(
        json.dumps({
            "default": {"itsdangerous": {"version": "==2.1.2"}},
            "develop": {"pytest": {"version": "==7.4.0"}},
        }),
        encoding="utf-8",
    )

    unresolved: list[str] = []
    deps, found = parse_manifests(tmp_path, unresolved_out=unresolved)
    assert found is True
    by_name = {name.lower(): ver for name, ver, eco, _ in deps if eco == "PyPI"}

    assert by_name["requests"] == "2.31.0"
    assert by_name["django"] == "4.2.0rc1"
    assert by_name["torch"] == "2.1.0+cpu"
    assert by_name["click"] == "8.1.7"
    assert by_name["jinja2"] == "3.1.2"
    assert by_name["certifi"] == "2023.7.22"
    assert by_name["idna"] == "3.4"
    assert by_name["itsdangerous"] == "2.1.2"
    assert by_name["pytest"] == "7.4.0"

    # Non-exact ranges MUST NOT be treated as installed versions
    for ranged in ("flask", "pydantic", "urllib3", "werkzeug"):
        assert ranged not in by_name, f"Lower bound {ranged} was wrongly treated as exact installed version"
    assert any("flask" in u for u in unresolved)
    assert any("werkzeug" in u for u in unresolved)


# ---------------------------------------------------------------------------
# #8 npm package-lock.json v1/v2/v3 parsing & deduplication
# ---------------------------------------------------------------------------

def test_08_npm_package_lock_v1_v2_v3_and_deduplication(tmp_path: Path) -> None:
    from pysentra.scanner.code_checks import parse_manifests

    # v2/v3 lockfile + package.json with ranges
    web = tmp_path / "web"
    web.mkdir()
    (web / "package.json").write_text(
        json.dumps({
            "dependencies": {"express": "^4.18.0", "lodash": "4.17.20"},
            "devDependencies": {"jest": "~29.0.0"},
        }),
        encoding="utf-8",
    )
    (web / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "web", "version": "1.0.0"},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/express/node_modules/qs": {"version": "6.11.0"},
                "node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@scope/pkg": {"version": "2.0.0-beta.1"},
                "node_modules/local-link": {"link": True, "resolved": "../local"},
                "node_modules/dup-parent/node_modules/qs": {"version": "6.11.0"},
            },
        }),
        encoding="utf-8",
    )

    # v1 lockfile with nested transitive dependencies
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 1,
            "dependencies": {
                "axios": {
                    "version": "0.21.1",
                    "dependencies": {
                        "follow-redirects": {"version": "1.14.1"},
                    },
                },
            },
        }),
        encoding="utf-8",
    )

    unresolved: list[str] = []
    deps, found = parse_manifests(tmp_path, unresolved_out=unresolved)
    assert found is True
    npm_pairs = [(n, v) for n, v, eco, _ in deps if eco == "npm"]

    assert ("express", "4.18.2") in npm_pairs
    assert ("qs", "6.11.0") in npm_pairs
    assert ("lodash", "4.17.20") in npm_pairs
    assert ("@scope/pkg", "2.0.0-beta.1") in npm_pairs
    assert ("axios", "0.21.1") in npm_pairs
    assert ("follow-redirects", "1.14.1") in npm_pairs

    # Ranges from package.json must NOT be treated as exact installed versions
    assert ("express", "4.18.0") not in npm_pairs
    assert ("jest", "29.0.0") not in npm_pairs
    # Linked local entry skipped
    assert not any(n == "local-link" for n, _ in npm_pairs)
    # Deduplicated
    assert npm_pairs.count(("qs", "6.11.0")) == 1
    assert npm_pairs.count(("lodash", "4.17.20")) == 1


# ---------------------------------------------------------------------------
# #9 Go require blocks and full valid version strings
# ---------------------------------------------------------------------------

def test_09_go_mod_require_blocks_and_full_versions(tmp_path: Path) -> None:
    from pysentra.scanner.code_checks import parse_manifests

    go_mod = tmp_path / "go.mod"
    go_mod.write_text(
        "module example.test/app\n\n"
        "go 1.21\n\n"
        "require golang.org/x/net v0.17.0 // indirect\n\n"
        "require (\n"
        "    github.com/gin-gonic/gin v1.9.1\n"
        "    golang.org/x/crypto v0.0.0-20230101000000-abcdef123456 // indirect\n"
        "    github.com/dgrijalva/jwt-go v3.2.0+incompatible\n"
        "    github.com/pkg/pre v1.2.3-rc.1\n"
        ")\n\n"
        "replace (\n"
        "    github.com/old/mod v1.0.0 => github.com/new/mod v1.0.1\n"
        ")\n",
        encoding="utf-8",
    )

    deps, found = parse_manifests(tmp_path)
    assert found is True
    go_deps = {name: ver for name, ver, eco, _ in deps if eco == "Go"}

    assert go_deps["golang.org/x/net"] == "0.17.0"
    assert go_deps["github.com/gin-gonic/gin"] == "1.9.1"
    assert go_deps["golang.org/x/crypto"] == "0.0.0-20230101000000-abcdef123456"
    assert go_deps["github.com/dgrijalva/jwt-go"] == "3.2.0+incompatible"
    assert go_deps["github.com/pkg/pre"] == "1.2.3-rc.1"
    assert "github.com/old/mod" not in go_deps


# ---------------------------------------------------------------------------
# #10 Minimal OSV metadata and explicit --offline mode
# ---------------------------------------------------------------------------

def test_10_osv_sends_minimal_metadata_and_offline_skips_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pysentra.scanner.runner import run_scan

    proj = tmp_path / "secret_proj_name"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.31.0  # secret internal note\n", encoding="utf-8")

    payloads: list[Dict[str, Any]] = []

    def mock_post(_self: Any, url: str, **kwargs: Any) -> requests.Response:
        assert url == "https://api.osv.dev/v1/query"
        payloads.append(kwargs["json"])
        return _make_response('{"vulns": []}', 200, {"Content-Type": "application/json"})

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(requests.Session, "post", mock_post)

    # Online mode sends strictly package name, ecosystem, version
    _, _, rep_online = run_scan(str(proj), [], 5.0, offline=False)
    assert len(payloads) == 1
    assert set(payloads[0].keys()) == {"package", "version"}
    assert set(payloads[0]["package"].keys()) == {"name", "ecosystem"}
    serialized = json.dumps(payloads[0])
    assert "secret_proj_name" not in serialized
    assert "secret internal note" not in serialized
    assert rep_online["dependency_status"]["status"] == "clean"

    # Offline mode makes zero outbound OSV requests and marks status offline
    payloads.clear()
    _, _, rep_offline = run_scan(str(proj), [], 5.0, offline=True)
    assert payloads == []
    assert rep_offline["dependency_status"]["status"] == "offline"
    assert any(
        n["check"] == "dependency_osv" and n["status"] == "offline"
        for n in rep_offline["assessment_notes"]
    )


# ---------------------------------------------------------------------------
# #11 Admin-path detection false positives
# ---------------------------------------------------------------------------

def test_11_admin_path_ignores_login_soft404_and_spa_fallback() -> None:
    from pysentra.scanner import authz_checks

    class StubCtx:
        def __init__(self, responses: Dict[str, requests.Response]) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = None
            self.second_auth_token = None
            self.responses = responses

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            return self.responses.get(url, _make_response("not found", 404))

    # Login page returning 200
    login_ctx = StubCtx({
        "http://demo.local/admin": _make_response(
            '<form><input name="username"><input type="password" name="password"><button>Sign in</button></form>',
            200,
        ),
    })
    assert not any("admin path" in f.title.lower() for f in authz_checks.run(login_ctx))

    # SPA catch-all returning identical HTML for /admin and unknown control path
    spa_html = "<html><body><div id='root'></div><script src='/app.js'></script></body></html>"
    spa_ctx = StubCtx({
        "http://demo.local/admin": _make_response(spa_html, 200),
        "http://demo.local/pysentra-nonexistent-check": _make_response(spa_html, 200),
    })
    assert not any("admin path" in f.title.lower() for f in authz_checks.run(spa_ctx))

    # Soft-404 returning 200
    soft404_ctx = StubCtx({
        "http://demo.local/admin": _make_response("<h1>404 Page Not Found</h1>", 200),
    })
    assert not any("admin path" in f.title.lower() for f in authz_checks.run(soft404_ctx))

    # Real unauthenticated admin panel IS still detected
    real_ctx = StubCtx({
        "http://demo.local/admin": _make_response("<h1>Admin Dashboard</h1><p>Manage users</p>", 200),
        "http://demo.local/pysentra-nonexistent-check": _make_response("Not Found", 404),
    })
    assert any("admin path" in f.title.lower() for f in authz_checks.run(real_ctx))


# ---------------------------------------------------------------------------
# #12 JSON vs HTML reflection false positives
# ---------------------------------------------------------------------------

def test_12_reflection_ignores_json_plain_and_escaped_responses() -> None:
    from pysentra.scanner import input_checks

    probe = "pysentra<xss_probe>"

    class StubCtx:
        def __init__(self, search_resp: requests.Response) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = None
            self.second_auth_token = None
            self.search_resp = search_resp

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            if "/search" in url:
                return self.search_resp
            return _make_response("[]", 200, {"Content-Type": "application/json"})

    # JSON response echoing probe string is NOT HTML XSS
    json_ctx = StubCtx(_make_response(json.dumps({"q": probe}), 200, {"Content-Type": "application/json"}))
    assert not any("Reflected input" in f.title for f in input_checks.run(json_ctx))

    # Plain text response is NOT HTML XSS
    plain_ctx = StubCtx(_make_response(f"q={probe}", 200, {"Content-Type": "text/plain; charset=utf-8"}))
    assert not any("Reflected input" in f.title for f in input_checks.run(plain_ctx))

    # Properly HTML-escaped response is NOT XSS
    esc_ctx = StubCtx(
        _make_response("<p>pysentra&lt;xss_probe&gt;</p>", 200, {"Content-Type": "text/html; charset=utf-8"})
    )
    assert not any("Reflected input" in f.title for f in input_checks.run(esc_ctx))

    # Unencoded HTML reflection IS flagged
    html_ctx = StubCtx(_make_response(f"<p>Results: {probe}</p>", 200, {"Content-Type": "text/html; charset=utf-8"}))
    assert any("Reflected input" in f.title for f in input_checks.run(html_ctx))


# ---------------------------------------------------------------------------
# #13 SQL error signature false positives
# ---------------------------------------------------------------------------

def test_13_sql_error_signatures_avoid_benign_text_and_detect_real_errors() -> None:
    from pysentra.scanner import input_checks

    class StubCtx:
        def __init__(self, responses: Dict[str, requests.Response]) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = None
            self.second_auth_token = None
            self.responses = responses

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            return self.responses.get(url, _make_response("ok", 200, {"Content-Type": "text/plain"}))

    # Normal JSON mentioning SQL/SQLite must NOT trigger
    benign_body = json.dumps([{"id": 1, "bio": "SQL and SQLite developer, syntax error fixer"}])
    benign_ctx = StubCtx({
        "http://demo.local/api/v1/users": _make_response(benign_body, 200, {"Content-Type": "application/json"}),
        "http://demo.local/api/v1/users?sort='": _make_response(benign_body, 200, {"Content-Type": "application/json"}),
    })
    assert not any("SQL error" in f.title for f in input_checks.run(benign_ctx))

    # Real SQLite error introduced by quote probe MUST trigger
    err_ctx = StubCtx({
        "http://demo.local/api/v1/users": _make_response("[]", 200, {"Content-Type": "application/json"}),
        "http://demo.local/api/v1/users?sort='": _make_response(
            'sqlite3.OperationalError: near "\'": syntax error', 500, {"Content-Type": "text/plain"}
        ),
    })
    assert any("SQL error" in f.title for f in input_checks.run(err_ctx))


# ---------------------------------------------------------------------------
# #14 Set-Cookie multiple headers & strict attribute parsing
# ---------------------------------------------------------------------------

def test_14_set_cookie_parses_multiple_headers_and_attributes_strictly() -> None:
    from pysentra.scanner import auth_checks

    class RawHeaders:
        def __init__(self, cookies: list[str]) -> None:
            self._cookies = cookies

        def getlist(self, name: str) -> list[str]:
            return self._cookies if name.lower() == "set-cookie" else []

    class RawObj:
        def __init__(self, cookies: list[str]) -> None:
            self.headers = RawHeaders(cookies)

    class StubCtx:
        def __init__(self, resp: requests.Response) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = None
            self.second_auth_token = None
            self.resp = resp

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            if url.endswith("/"):
                return self.resp
            return _make_response("ok", 404)

    # Cookie name/value containing attribute words must NOT satisfy security flags
    sneaky = _make_response("<h1>ok</h1>", 200, {"Set-Cookie": "httponly_secure_samesite=123; Path=/"})
    findings_sneaky = auth_checks.run(StubCtx(sneaky))
    cookie_f = next(f for f in findings_sneaky if "Session cookie" in f.title)
    for attr in ("HttpOnly", "Secure", "SameSite"):
        assert attr in cookie_f.description
    assert "=123" not in cookie_f.poc_response_snippet

    # Multiple Set-Cookie headers: first hardened, second weak -> must still flag second
    multi = _make_response("<h1>ok</h1>", 200, {})
    multi.raw = RawObj([
        "prefs=dark; HttpOnly; Secure; SameSite=Strict; Path=/",
        "session=secretval99; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
    ])
    findings_multi = auth_checks.run(StubCtx(multi))
    cookie_multi = next(f for f in findings_multi if "Session cookie" in f.title)
    assert "secretval99" not in cookie_multi.poc_response_snippet
    assert "session=[REDACTED]" in cookie_multi.poc_response_snippet
    for attr in ("HttpOnly", "Secure", "SameSite"):
        assert attr in cookie_multi.description

    # Fully hardened cookie produces zero cookie findings
    hardened = _make_response(
        "<h1>ok</h1>",
        200,
        {"Set-Cookie": "session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/"},
    )
    assert not any("Session cookie" in f.title for f in auth_checks.run(StubCtx(hardened)))


# ---------------------------------------------------------------------------
# #15 Structured API field analysis (JSON keys, not substring matches)
# ---------------------------------------------------------------------------

def test_15_api_checks_inspect_json_keys_not_prose_substrings() -> None:
    from pysentra.scanner import api_checks

    class StubCtx:
        def __init__(self, resp: requests.Response) -> None:
            self.target = "http://demo.local"
            self.test_app = False
            self.auth_token = None
            self.second_auth_token = None
            self.resp = resp

        def request(self, method: str, url: str, module: str, **kwargs: Any) -> requests.Response:
            if url.endswith("/api/v1/users"):
                return self.resp
            return _make_response("ok", 404)

    # Prose mentioning password/email inside a benign JSON message must NOT trigger sensitive fields
    prose_resp = _make_response(
        json.dumps({"message": "Password reset email instructions are configured in settings"}),
        200,
        {"Content-Type": "application/json", "X-RateLimit-Limit": "100"},
    )
    assert not any("sensitive user fields" in f.title for f in api_checks.run(StubCtx(prose_resp)))

    # Non-JSON HTML page mentioning email/password must NOT trigger API sensitive fields or rate limit
    html_resp = _make_response(
        "<html><body>Please enter your email and password</body></html>",
        200,
        {"Content-Type": "text/html"},
    )
    assert len(api_checks.run(StubCtx(html_resp))) == 0

    # Real JSON exposing password_hash and email keys MUST trigger and redact values
    secret_hash = "bcrypt$real_hash_value_999"
    real_email = "user@private.test"
    real_resp = _make_response(
        json.dumps([{"id": 1, "profile": {"email": real_email}, "password_hash": secret_hash}]),
        200,
        {"Content-Type": "APPLICATION/JSON; charset=utf-8"},
    )
    findings = api_checks.run(StubCtx(real_resp))
    sens = next(f for f in findings if "sensitive user fields" in f.title)
    assert "email" in sens.description
    assert "password_hash" in sens.description
    assert secret_hash not in sens.poc_response_snippet
    assert real_email not in sens.poc_response_snippet
    assert any("rate-limit headers absent" in f.title for f in findings)


# ---------------------------------------------------------------------------
# #16 Unique, owner-private, atomic report directories
# ---------------------------------------------------------------------------

def test_16_report_directories_are_unique_private_and_atomic(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import stat

    from pysentra.scanner.runner import run_scan

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("x = 1\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    _, dir1, _ = run_scan(str(proj), [], 5.0, offline=True)
    _, dir2, _ = run_scan(str(proj), [], 5.0, offline=True)

    assert dir1 != dir2, "Consecutive scans must never overwrite the same report directory"
    assert dir1.is_dir() and dir2.is_dir()

    # Check POSIX owner-only permissions (0700 dirs, 0600 files)
    dir_mode = stat.S_IMODE(dir1.stat().st_mode)
    json_mode = stat.S_IMODE((dir1 / "report.json").stat().st_mode)
    html_mode = stat.S_IMODE((dir1 / "report.html").stat().st_mode)
    assert dir_mode == 0o700, f"Expected 0700 report dir, got {oct(dir_mode)}"
    assert json_mode == 0o600, f"Expected 0600 report.json, got {oct(json_mode)}"
    assert html_mode == 0o600, f"Expected 0600 report.html, got {oct(html_mode)}"
    # No leftover temp files
    assert {p.name for p in dir1.iterdir()} == {"report.json", "report.html"}


# ---------------------------------------------------------------------------
# #17 Unimplemented --headless-browser flag removed and docs updated
# ---------------------------------------------------------------------------

def test_17_headless_browser_flag_removed_from_cli_and_docs(capsys: pytest.CaptureFixture[Any]) -> None:
    from pysentra.cli import main

    with pytest.raises(SystemExit) as exc_help:
        main(["scan", "--help"])
    assert exc_help.value.code == 0
    help_text = capsys.readouterr().out
    assert "--headless-browser" not in help_text

    with pytest.raises(SystemExit) as exc_bad:
        main(["scan", ".", "--i-am-authorized", "--headless-browser", "--no-open"])
    assert exc_bad.value.code != 0

    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    assert "--headless-browser" not in readme


# ---------------------------------------------------------------------------
# #18 Reject NaN/inf rate limits and honor valid sub-0.1 rates
# ---------------------------------------------------------------------------

def test_18_rate_limit_rejects_nan_inf_and_honors_sub_0_1() -> None:
    import math

    from pysentra.cli import validate_rate_limit
    from pysentra.scanner.runner import ScanContext

    for bad in ("nan", "NaN", "inf", "-inf", "Infinity", "0", "-0.5", "abc"):
        with pytest.raises(Exception):
            validate_rate_limit(bad)

    assert validate_rate_limit("0.05") == 0.05
    ctx = ScanContext("http://demo.local", rate_limit=0.05)
    assert math.isclose(ctx.interval, 20.0), f"Expected 20.0s interval for 0.05 req/s, got {ctx.interval}"

    for bad_num in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0):
        with pytest.raises(ValueError):
            ScanContext("http://demo.local", rate_limit=bad_num)


# ---------------------------------------------------------------------------
# #19 Hardening: dashboard headers, HTML audit JSON, gitignore/symlinks, version sync
# ---------------------------------------------------------------------------

def test_19_dashboard_headers_report_rendering_manifest_gitignore_and_version(tmp_path: Path) -> None:
    import pysentra
    from pysentra.cli import __version__ as cli_version
    from pysentra.dashboard.server import create_app

    # 1. Version consistency
    assert pysentra.__version__ == cli_version

    # 2. Dashboard defensive headers
    rep_dir = tmp_path / "rep"
    write_report(
        rep_dir,
        str(tmp_path),
        [],
        [{"timestamp": "2026-12-22T00:00:00Z", "method": "STATIC_CODE_SCAN", "url": str(tmp_path), "module": "code"}],
        assessment_notes=[{"check": "idor", "status": "skipped", "reason": "missing second token"}],
        dependency_status={"status": "offline", "checked": 0, "failed": 0, "invalid_responses": 0, "unresolved": 0},
    )
    client = create_app(rep_dir).test_client()
    resp = client.get("/")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Cache-Control") == "no-store"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert "offline" in resp.get_data(as_text=True).lower()

    # 3. HTML report renders valid JSON audit log + dependency_status + assessment_notes
    html_report = (rep_dir / "report.html").read_text(encoding="utf-8")
    assert '"STATIC_CODE_SCAN"' in html_report
    assert "offline" in html_report.lower()
    assert "missing second token" in html_report

    # 4. parse_manifests honors .gitignore patterns
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".gitignore").write_text("ignored_dir/\n", encoding="utf-8")
    ign = proj / "ignored_dir"
    ign.mkdir()
    (ign / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    deps, found = code_checks.parse_manifests(proj, custom_ignored=code_checks.parse_gitignore(proj))
    assert not deps
    assert found is False


















