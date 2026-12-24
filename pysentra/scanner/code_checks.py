"""Universal language-agnostic static code and dependency scanner."""

import fnmatch
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import requests

from pysentra.redact import REDACTED, redact_text
from pysentra.report.cvss import base_score
from pysentra.report.models import Finding

from .common import VECTORS

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB cap

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "pysentra-reports",
    ".idea",
    ".vscode",
    ".tox",
    ".eggs",
    "target",
    "vendor",
    "bin",
    "obj",
    ".tmp",
    "coverage",
    ".next",
    ".nuxt",
    "tests",
    "test",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".exe", ".dll",
    ".so", ".dylib", ".pyc", ".pyo", ".class", ".jar", ".war", ".ear",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".avi",
    ".iso", ".bin", ".dat", ".pkl", ".sqlite", ".db",
}

SENSITIVE_FILENAMES = {
    ".env": ("Critical", "Environment file containing credentials in directory root."),
    ".env.local": ("Critical", "Local environment file found in directory."),
    ".env.production": ("Critical", "Production environment file found in directory."),
    ".env.prod": ("Critical", "Production environment file found in directory."),
    ".env.staging": ("Critical", "Staging environment file found in directory."),
    "id_rsa": ("Critical", "Private RSA SSH key found in filesystem."),
    "id_ed25519": ("Critical", "Private Ed25519 SSH key found in filesystem."),
    "id_dsa": ("Critical", "Private DSA SSH key found in filesystem."),
    "id_ecdsa": ("Critical", "Private ECDSA SSH key found in filesystem."),
    "application_default_credentials.json": ("Critical", "GCP default credentials file exposed in directory."),
    "service-account.json": ("Critical", "GCP service account private key file exposed in directory."),
}

SENSITIVE_FILE_EXTENSIONS = {
    ".pem": ("High", "Certificate/Private key file (.pem) present in directory."),
    ".key": ("High", "Private key file (.key) present in directory."),
    ".p12": ("High", "PKCS#12 certificate/key archive present in directory."),
    ".pfx": ("High", "PFX certificate/key archive present in directory."),
    ".dump": ("Medium", "Database dump file present in directory."),
}

# Regex patterns for secrets & credentials
SECRET_PATTERNS = [
    (
        "AWS Access Key ID",
        re.compile(r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])"),
        "Critical",
        "Found hardcoded AWS Access Key ID in source file.",
        "Revoke the AWS key in IAM immediately and load credentials from IAM roles or AWS Secrets Manager.",
    ),
    (
        "GCP API Key",
        re.compile(r"(?<![A-Za-z0-9_])(AIza[0-9A-Za-z\-_]{35})(?![A-Za-z0-9_])"),
        "High",
        "Found hardcoded Google Cloud Platform (GCP) API key.",
        "Rotate the GCP API key and configure restrictive constraints in the Google Cloud Console.",
    ),
    (
        "Stripe Secret Key",
        re.compile(r"(?<![a-zA-Z0-9_])(sk_live_[0-9a-zA-Z]{24,})(?![a-zA-Z0-9_])"),
        "Critical",
        "Found hardcoded Stripe live secret key.",
        "Roll the Stripe secret key in the Stripe Dashboard and inject it securely via environment variables.",
    ),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Critical",
        "Found embedded private key block in repository file.",
        "Remove the private key from source control, revoke the corresponding key pair, and rotate credentials.",
    ),
    (
        "Database Connection URI with Credentials",
        re.compile(r"(?:postgres|postgresql|mysql|mongodb|redis):\/\/[a-zA-Z0-9_\-\.]+:([^@\s'\"<>]+)@[a-zA-Z0-9_\-\.]+"),
        "High",
        "Found database connection URI containing plaintext credentials.",
        "Store database credentials in environment variables and use a secrets manager.",
    ),
    (
        "Hardcoded Secret / API Token",
        re.compile(r"""(?i)\b(?:api[_-]?key|auth[_-]?token|access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-\.]{16,})['"]"""),
        "High",
        "Potential hardcoded API token or secret key found.",
        "Remove hardcoded tokens from source code and load them from environment variables at runtime.",
    ),
    (
        "Hardcoded Password",
        re.compile(r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"]{8,})['"]"""),
        "Medium",
        "Potential hardcoded password found in source code.",
        "Remove hardcoded passwords and use secure environment configuration or secret storage.",
    ),
]

# Regex patterns for insecure configurations
CONFIG_PATTERNS = [
    (
        "Debug Mode Enabled in Code",
        re.compile(r"""(?i)\b(?:DEBUG\s*=\s*True|app\.debug\s*=\s*True|debug\s*=\s*True|["']DEBUG["']\s*:\s*True|NODE_ENV\s*===?\s*['"]development['"])"""),
        "Medium",
        "Debug mode appears to be hardcoded as enabled in application configuration.",
        "Ensure debug mode is disabled in production environments and configured via environment variables.",
    ),
    (
        "Wildcard CORS Configuration",
        re.compile(r"""(?i)(?:Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|cors\(\s*\{\s*origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\])"""),
        "Medium",
        "Wildcard CORS origin (*) detected in code.",
        "Specify explicit trusted origins instead of wildcard '*' when sensitive data or authentication is involved.",
    ),
    (
        "TLS Certificate Verification Disabled",
        re.compile(r"""(?i)\b(?:verify\s*=\s*False|verify_ssl\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|InsecureRequestWarning)"""),
        "High",
        "TLS/SSL certificate verification is explicitly disabled in network requests.",
        "Enable TLS verification (verify=True) to prevent Man-in-the-Middle (MitM) attacks.",
    ),
]

# Regex patterns for static code injection risks (Informational/Low)
INJECTION_PATTERNS = [
    (
        "Potential Dynamic Code Execution (eval)",
        re.compile(r"\beval\s*\("),
        {".py", ".js", ".ts", ".jsx", ".tsx", ".php"},
        "Low",
        "Dynamic code execution eval() detected. Untrusted input can lead to Arbitrary Code Execution.",
        "Avoid eval(). Use safe parsers such as ast.literal_eval, JSON.parse, or specific schema validators.",
    ),
    (
        "Potential Dynamic Code Execution (exec)",
        re.compile(r"\bexec\s*\("),
        {".py"},
        "Low",
        "Dynamic execution exec() detected. Untrusted input could execute arbitrary code.",
        "Refactor logic to eliminate exec() calls with dynamic strings.",
    ),
    (
        "Potential Command Injection (subprocess shell=True)",
        re.compile(r"subprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True"),
        {".py"},
        "Medium",
        "Subprocess invocation with shell=True detected. If arguments contain user input, shell injection is possible.",
        "Pass arguments as a list without shell=True, or sanitize arguments thoroughly.",
    ),
    (
        "Potential Insecure Deserialization (pickle.loads)",
        re.compile(r"\bpickle\.loads?\s*\("),
        {".py"},
        "Medium",
        "Use of pickle.loads() detected. Deserializing untrusted pickle payloads can result in remote code execution.",
        "Use safer serialization formats like JSON, MessagePack, or Protocol Buffers.",
    ),
    (
        "Potential Dynamic Function Evaluation (new Function)",
        re.compile(r"new\s+Function\s*\("),
        {".js", ".ts", ".jsx", ".tsx"},
        "Low",
        "Dynamic function constructor `new Function(...)` detected, which behaves similarly to eval().",
        "Avoid dynamic function constructors; use structured function dispatch instead.",
    ),
    (
        "Potential XSS via dangerouslySetInnerHTML",
        re.compile(r"dangerouslySetInnerHTML\s*="),
        {".js", ".ts", ".jsx", ".tsx"},
        "Low",
        "Use of dangerouslySetInnerHTML detected in frontend component.",
        "Sanitize HTML content using DOMPurify before rendering, or prefer safe React text rendering.",
    ),
    (
        "Potential DOM-based XSS (innerHTML / outerHTML)",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\("),
        {".js", ".ts", ".jsx", ".tsx", ".html"},
        "Medium",
        "Direct assignment to innerHTML/outerHTML or document.write detected. Untrusted input can lead to DOM XSS.",
        "Use textContent, createElement, or sanitize untrusted HTML with DOMPurify before DOM insertion.",
    ),
    (
        "Potential Insecure Deserialization (PHP unserialize)",
        re.compile(r"\bunserialize\s*\("),
        {".php"},
        "Medium",
        "Use of PHP unserialize() detected. Deserializing untrusted input can lead to object injection.",
        "Use json_decode() / json_encode() for data interchange instead of PHP serialize.",
    ),
    (
        "Potential SQL String Concatenation",
        re.compile(r"""(?i)(?:SELECT\s+.+\s+FROM\s+|INSERT\s+INTO\s+|UPDATE\s+.+\s+SET\s+|DELETE\s+FROM\s+)[^"']*\s*\+\s*[a-zA-Z_]"""),
        {".py", ".js", ".ts", ".java", ".php", ".go", ".rb", ".cs"},
        "Low",
        "Potential dynamic SQL string concatenation detected.",
        "Use parameterized queries, prepared statements, or ORM parameter binding.",
    ),
]


def create_code_finding(
    scope: str,
    title: str,
    description: str,
    component: str,
    severity: str,
    snippet: str,
    remediation: str,
) -> Finding:
    """Create a standardized Finding for local code scans."""
    vector = VECTORS.get(severity, VECTORS["Info"])
    return Finding(
        title=title,
        scope_area=scope,
        description=description,
        affected_component=component,
        severity=severity,
        cvss_score=base_score(vector),
        cvss_vector=vector,
        steps_to_reproduce=[
            f"Open file '{component}'.",
            "Inspect the identified line / snippet.",
            "Verify whether secret or untrusted input flows into this location.",
        ],
        poc_request=f"File: {component}",
        poc_response_snippet=snippet[:500] if snippet else "",
        business_impact="Vulnerabilities in source code or exposed secrets may compromise systems and data.",
        remediation=remediation,
    )


def is_binary_file(path: Path) -> bool:
    """Quickly check if a file is binary using extension and byte header inspection."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(1024)
            if b"\x00" in chunk:
                return True
        return False
    except Exception:
        return True


def parse_gitignore(root_dir: Path) -> Set[str]:
    """Parse basic ignored patterns from root .gitignore."""
    ignored: Set[str] = set()
    gi = root_dir / ".gitignore"
    if gi.is_file():
        try:
            for line in gi.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    ignored.add(line.strip("/"))
        except Exception:
            pass
    return ignored


def should_skip_path(path: Path, root_dir: Path, custom_ignored: Set[str]) -> bool:
    """Check if a path should be skipped during directory traversal."""
    if path == root_dir:
        return False
    parts = path.relative_to(root_dir).parts
    dir_parts = parts[:-1] if path.is_file() else parts
    if any(p in DEFAULT_IGNORE_DIRS for p in dir_parts):
        return True
    if custom_ignored:
        rel_str = path.relative_to(root_dir).as_posix()
        for pat in custom_ignored:
            if (
                fnmatch.fnmatch(path.name, pat)
                or fnmatch.fnmatch(rel_str, pat)
                or fnmatch.fnmatch(rel_str, f"{pat}/*")
                or any(fnmatch.fnmatch(p, pat) for p in parts)
            ):
                return True
    return False


def is_false_positive_secret(value: str) -> bool:
    """Filter out obvious placeholder values based solely on the candidate secret itself."""
    stripped = value.strip()
    if not stripped:
        return True
    lower = stripped.lower()
    if lower.startswith("${") and lower.endswith("}"):
        return True
    if lower.startswith("<") and lower.endswith(">"):
        return True
    placeholders = (
        "placeholder",
        "your_api_key",
        "your-api-key",
        "your_secret",
        "your-secret",
        "change_me",
        "changeme",
        "xxxxxxxx",
        "replace_with",
        "<your",
    )
    if any(p in lower for p in placeholders):
        return True
    exact_placeholders = frozenset({
        "example", "dummy", "sample", "test_key", "test_secret", "test_password",
        "password", "secret", "changeme", "todo", "fixme", "...",
    })
    return lower in exact_placeholders


def get_python_ignored_lines(content: str) -> Set[int]:
    """Identify line numbers inside docstrings or rule definition lists to prevent self-matching."""
    import ast

    ignored: Set[int] = set()
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                end_line = getattr(node, "end_lineno", node.lineno)
                for line_no in range(node.lineno, end_line + 1):
                    ignored.add(line_no)
            elif isinstance(node, ast.Assign):
                is_rule_def = any(
                    isinstance(tgt, ast.Name) and (tgt.id.endswith("_PATTERNS") or tgt.id.startswith("BANNED_"))
                    for tgt in node.targets
                )
                if is_rule_def:
                    end_line = getattr(node, "end_lineno", node.lineno)
                    for line_no in range(node.lineno, end_line + 1):
                        ignored.add(line_no)
    except Exception:
        pass
    return ignored


def check_file_contents(file_path: Path, rel_str: str) -> List[Finding]:
    """Perform single-pass inspection on a source code file."""
    findings: List[Finding] = []
    suffix = file_path.suffix.lower()

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    lines = content.splitlines()
    py_ignored_lines = get_python_ignored_lines(content) if suffix == ".py" else set()

    for line_idx, line in enumerate(lines, start=1):
        if line_idx in py_ignored_lines:
            continue
        line_strip = line.strip()
        if not line_strip or line_strip.startswith(("//", "#", "/*", "*", "<!--")):
            continue

        loc_str = f"{rel_str}:{line_idx}"

        # 1. Secrets check
        for name, pattern, severity, desc, remediation in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                candidate = match.group(1) if match.lastindex else match.group(0)
                if name not in (
                    "AWS Access Key ID",
                    "GCP API Key",
                    "Stripe Secret Key",
                    "Private Key Block",
                ) and is_false_positive_secret(candidate):
                    continue
                if match.lastindex:
                    redacted_line = (
                        line[: match.start(1)] + REDACTED + line[match.end(1) :]
                    ).strip()
                else:
                    redacted_line = line_strip
                redacted_line = redact_text(redacted_line)
                findings.append(
                    create_code_finding(
                        scope="Source Code Security & Secrets",
                        title=name,
                        description=desc,
                        component=loc_str,
                        severity=severity,
                        snippet=redacted_line,
                        remediation=remediation,
                    )
                )

        # 2. Insecure Config check
        for name, pattern, severity, desc, remediation in CONFIG_PATTERNS:
            if pattern.search(line):
                findings.append(
                    create_code_finding(
                        scope="Insecure Configuration",
                        title=name,
                        description=desc,
                        component=loc_str,
                        severity=severity,
                        snippet=line_strip,
                        remediation=remediation,
                    )
                )

        # 3. Static Injection Risks
        for name, pattern, target_exts, severity, desc, remediation in INJECTION_PATTERNS:
            if suffix in target_exts and pattern.search(line):
                findings.append(
                    create_code_finding(
                        scope="Static Code Analysis",
                        title=name,
                        description=desc,
                        component=loc_str,
                        severity=severity,
                        snippet=line_strip,
                        remediation=remediation,
                    )
                )

    return findings


UNSUPPORTED_MANIFEST_NAMES = frozenset({
    "Cargo.toml",
    "Cargo.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "go.sum",
    "Gemfile",
    "mix.exs",
    "mix.lock",
})


def query_osv_batch(
    dependencies: List[Tuple[str, str, str, str]],
    status_out: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Query the free OSV.dev vulnerability API for known package CVEs."""
    findings: List[Finding] = []
    stats: Dict[str, Any] = {
        "status": "clean",
        "checked": 0,
        "vulnerable": 0,
        "failed": 0,
        "invalid_responses": 0,
        "unresolved": 0,
        "unsupported_manifests": [],
        "errors": [],
    }
    if not dependencies:
        if status_out is not None:
            status_out.update(stats)
        return findings

    session = requests.Session()

    for pkg_name, version, ecosystem, manifest_path in dependencies:
        try:
            payload = {
                "package": {"name": pkg_name, "ecosystem": ecosystem},
                "version": version,
            }
            resp = session.post("https://api.osv.dev/v1/query", json=payload, timeout=3, allow_redirects=False)
            if resp.status_code != 200:
                stats["failed"] += 1
                stats["errors"].append(f"{ecosystem}:{pkg_name}@{version}: HTTP {resp.status_code}")
                continue
            try:
                data = resp.json()
            except ValueError:
                stats["invalid_responses"] += 1
                stats["errors"].append(f"{ecosystem}:{pkg_name}@{version}: invalid JSON response")
                continue
            if not isinstance(data, dict) or ("vulns" in data and not isinstance(data["vulns"], list)):
                stats["invalid_responses"] += 1
                stats["errors"].append(f"{ecosystem}:{pkg_name}@{version}: unexpected response schema")
                continue
            stats["checked"] += 1
            vulns = data.get("vulns", [])
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    stats["invalid_responses"] += 1
                    continue
                vuln_id = vuln.get("id", "VULN")
                summary = vuln.get("summary") or vuln.get("details") or "Known security vulnerability"
                raw_aliases = vuln.get("aliases", [])
                if (
                    not isinstance(vuln_id, str)
                    or not isinstance(summary, str)
                    or not isinstance(raw_aliases, list)
                    or not all(isinstance(alias, str) for alias in raw_aliases)
                ):
                    stats["invalid_responses"] += 1
                    continue
                aliases = ", ".join(raw_aliases)
                if aliases:
                    summary += f" ({aliases})"
                stats["vulnerable"] += 1
                findings.append(
                    create_code_finding(
                        scope="Dependency Vulnerabilities",
                        title=f"Vulnerable Dependency: {pkg_name} {version} ({vuln_id})",
                        description=f"Package {pkg_name} {version} is affected by {vuln_id}: {summary[:200]}",
                        component=f"{manifest_path} ({pkg_name}=={version})",
                        severity="High",
                        snippet=f"{pkg_name}=={version}\nOSV ID: {vuln_id}\nAliases: {aliases}",
                        remediation=f"Upgrade {pkg_name} to a secure, non-vulnerable version.",
                    )
                )
        except requests.RequestException as exc:
            stats["failed"] += 1
            stats["errors"].append(f"{ecosystem}:{pkg_name}@{version}: {type(exc).__name__}")

    if stats["checked"] == 0 and stats["invalid_responses"] > 0 and stats["failed"] == 0:
        stats["status"] = "invalid_response"
    elif stats["checked"] == 0 and stats["failed"] > 0:
        stats["status"] = "unavailable"
    elif stats["failed"] > 0 or stats["invalid_responses"] > 0:
        stats["status"] = "incomplete"
    elif stats["vulnerable"] > 0:
        stats["status"] = "vulnerable"
    else:
        stats["status"] = "clean"

    if status_out is not None:
        status_out.update(stats)
    return findings


_PY_REQ_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._\-]*)"
    r"(?:\[[^\]]*\])?"
    r"\s*(===|==|>=|<=|~=|!=|>|<)\s*"
    r"([A-Za-z0-9][A-Za-z0-9._\-+!*]*)"
)


def _normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_python_requirement(
    line: str,
    rel_p: str,
    add_dep: Callable[[str, str, str, str], None],
    unresolved: List[str],
) -> None:
    cleaned = line.strip().split("#", 1)[0].split(";", 1)[0].strip()
    if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://")):
        return
    # Strip trailing pip flags (e.g. --hash=...)
    cleaned = re.split(r"\s+--", cleaned, maxsplit=1)[0].strip()
    match = _PY_REQ_RE.match(cleaned)
    if not match:
        unresolved.append(f"{rel_p}: {cleaned}")
        return
    name, op, ver = match.group(1).strip(), match.group(2), match.group(3).strip()
    rest = cleaned[match.end():].strip()
    if op in ("==", "===") and not rest and "*" not in ver:
        add_dep(name, ver, "PyPI", rel_p)
    else:
        unresolved.append(f"{rel_p}: {cleaned}")


def _parse_toml_lock_packages(content: str, rel_p: str, add_dep: Callable[[str, str, str, str], None]) -> None:
    in_pkg = False
    name: Optional[str] = None
    version: Optional[str] = None
    for raw in content.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if in_pkg and name and version:
                add_dep(name, version, "PyPI", rel_p)
            in_pkg = True
            name = None
            version = None
            continue
        if line.startswith("[") and not line.startswith("[["):
            if in_pkg and name and version:
                add_dep(name, version, "PyPI", rel_p)
            in_pkg = False
            continue
        if not in_pkg:
            continue
        m_name = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', line)
        if m_name:
            name = m_name.group(1).strip()
        m_ver = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', line)
        if m_ver:
            version = m_ver.group(1).strip()
    if in_pkg and name and version:
        add_dep(name, version, "PyPI", rel_p)


def _parse_pyproject_toml(
    content: str,
    rel_p: str,
    add_dep: Callable[[str, str, str, str], None],
    unresolved: List[str],
) -> None:
    section = ""
    in_deps_list = False
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        sec_match = re.match(r"^\[([^\]]+)\]$", line)
        if sec_match:
            section = sec_match.group(1).strip()
            in_deps_list = False
            continue
        if section == "project" and re.match(r"^dependencies\s*=\s*\[", line):
            in_deps_list = True
            inline = line.split("[", 1)[1]
            if "]" in inline:
                inline = inline.split("]", 1)[0]
                in_deps_list = False
            for item in re.findall(r"""["']([^"']+)["']""", inline):
                _parse_python_requirement(item, rel_p, add_dep, unresolved)
            continue
        if section == "project.optional-dependencies" and "=" in line and "[" in line:
            in_deps_list = True
            inline = line.split("[", 1)[1]
            if "]" in inline:
                inline = inline.split("]", 1)[0]
                in_deps_list = False
            for item in re.findall(r"""["']([^"']+)["']""", inline):
                _parse_python_requirement(item, rel_p, add_dep, unresolved)
            continue
        if in_deps_list:
            chunk = line.split("]", 1)[0] if "]" in line else line
            for item in re.findall(r"""["']([^"']+)["']""", chunk):
                _parse_python_requirement(item, rel_p, add_dep, unresolved)
            if "]" in line:
                in_deps_list = False
            continue
        if section == "tool.poetry.dependencies":
            m_kv = re.match(r'^([A-Za-z0-9._\-]+)\s*=\s*["\']([^"\']+)["\']', line)
            if m_kv:
                pkg, spec = m_kv.group(1), m_kv.group(2).strip()
                if pkg.lower() == "python":
                    continue
                if re.match(r"^[0-9][A-Za-z0-9._\-+!]*$", spec):
                    add_dep(pkg, spec, "PyPI", rel_p)
                else:
                    unresolved.append(f"{rel_p}: {pkg} {spec}")


_EXACT_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")


def _parse_npm_lock_v1_deps(
    deps_dict: Any,
    rel_p: str,
    add_dep: Callable[[str, str, str, str], None],
) -> None:
    if not isinstance(deps_dict, dict):
        return
    for name, meta in deps_dict.items():
        if not isinstance(meta, dict):
            continue
        ver = str(meta.get("version", "")).strip()
        if ver and not ver.startswith(("file:", "link:", "git+", "http://", "https://")):
            add_dep(name, ver, "npm", rel_p)
        nested = meta.get("dependencies")
        if nested:
            _parse_npm_lock_v1_deps(nested, rel_p, add_dep)


_GO_REQ_LINE_RE = re.compile(
    r"""^["']?([^\s"'()]+)["']?\s+v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?)$"""
)


def _parse_go_mod(content: str, rel_p: str, add_dep: Callable[[str, str, str, str], None]) -> None:
    in_require_block = False
    for raw in content.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            match = _GO_REQ_LINE_RE.match(line)
            if match:
                add_dep(match.group(1), match.group(2), "Go", rel_p)
            continue
        if re.match(r"^require\s*\($", line):
            in_require_block = True
            continue
        if line.startswith("require "):
            rest = line[len("require "):].strip()
            match = _GO_REQ_LINE_RE.match(rest)
            if match:
                add_dep(match.group(1), match.group(2), "Go", rel_p)


def parse_manifests(
    root_dir: Path,
    unresolved_out: Optional[List[str]] = None,
    custom_ignored: Optional[Set[str]] = None,
) -> Tuple[List[Tuple[str, str, str, str]], bool]:
    """Detect and parse dependency manifests across Python, Node, Java, Go, Ruby, PHP."""
    dependencies: List[Tuple[str, str, str, str]] = []
    seen: Set[Tuple[str, str, str]] = set()
    unresolved: List[str] = []
    ignored = custom_ignored if custom_ignored is not None else set()
    manifest_found = False

    def add_dep(name: str, version: str, ecosystem: str, rel_p: str) -> None:
        norm_name = _normalize_py_name(name) if ecosystem == "PyPI" else name
        key = (norm_name, version, ecosystem)
        if key not in seen:
            seen.add(key)
            dependencies.append((name, version, ecosystem, rel_p))

    # 1a. requirements*.txt
    for req_file in root_dir.glob("**/requirements*.txt"):
        if should_skip_path(req_file, root_dir, ignored):
            continue
        manifest_found = True
        rel_p = str(req_file.relative_to(root_dir))
        try:
            for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                _parse_python_requirement(line, rel_p, add_dep, unresolved)
        except Exception:
            pass

    # 1b. pyproject.toml
    for pyproject in root_dir.glob("**/pyproject.toml"):
        if should_skip_path(pyproject, root_dir, ignored):
            continue
        manifest_found = True
        rel_p = str(pyproject.relative_to(root_dir))
        try:
            _parse_pyproject_toml(pyproject.read_text(encoding="utf-8", errors="ignore"), rel_p, add_dep, unresolved)
        except Exception:
            pass

    # 1c. poetry.lock / uv.lock
    for lock_name in ("poetry.lock", "uv.lock"):
        for lock_file in root_dir.glob(f"**/{lock_name}"):
            if should_skip_path(lock_file, root_dir, ignored):
                continue
            manifest_found = True
            rel_p = str(lock_file.relative_to(root_dir))
            try:
                _parse_toml_lock_packages(lock_file.read_text(encoding="utf-8", errors="ignore"), rel_p, add_dep)
            except Exception:
                pass

    # 1d. Pipfile.lock
    for pip_lock in root_dir.glob("**/Pipfile.lock"):
        if should_skip_path(pip_lock, root_dir, ignored):
            continue
        manifest_found = True
        rel_p = str(pip_lock.relative_to(root_dir))
        try:
            data = json.loads(pip_lock.read_text(encoding="utf-8", errors="ignore"))
            for section in ("default", "develop"):
                pkgs = data.get(section, {})
                if isinstance(pkgs, dict):
                    for name, meta in pkgs.items():
                        if isinstance(meta, dict):
                            raw_ver = str(meta.get("version", "")).strip()
                            if raw_ver.startswith(("==", "===")):
                                ver = raw_ver.lstrip("=").strip()
                                if ver:
                                    add_dep(name, ver, "PyPI", rel_p)
        except Exception:
            pass

    # 2a. package-lock.json (v1, v2, v3)
    locked_npm_dirs: Set[Path] = set()
    for pkg_lock in root_dir.glob("**/package-lock.json"):
        if should_skip_path(pkg_lock, root_dir, ignored):
            continue
        manifest_found = True
        locked_npm_dirs.add(pkg_lock.parent)
        rel_p = str(pkg_lock.relative_to(root_dir))
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(data, dict) and isinstance(data.get("packages"), dict):
                for pkg_path, meta in data["packages"].items():
                    if not pkg_path or not isinstance(meta, dict) or meta.get("link"):
                        continue
                    ver = str(meta.get("version", "")).strip()
                    if not ver:
                        continue
                    name = str(meta.get("name", "")).strip()
                    if not name:
                        if "node_modules/" in pkg_path:
                            name = pkg_path.rsplit("node_modules/", 1)[1].strip("/")
                        else:
                            continue
                    if name:
                        add_dep(name, ver, "npm", rel_p)
            elif isinstance(data, dict) and isinstance(data.get("dependencies"), dict):
                _parse_npm_lock_v1_deps(data["dependencies"], rel_p, add_dep)
        except Exception:
            pass

    # 2b. package.json (exact pinned versions only; ranges marked unresolved if unlocked)
    for pkg_json in root_dir.glob("**/package.json"):
        if should_skip_path(pkg_json, root_dir, ignored):
            continue
        manifest_found = True
        rel_p = str(pkg_json.relative_to(root_dir))
        has_lock = pkg_json.parent in locked_npm_dirs
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for name, ver in deps.items():
                ver_str = str(ver).strip()
                if _EXACT_SEMVER_RE.match(ver_str):
                    add_dep(name, ver_str, "npm", rel_p)
                elif not has_lock:
                    unresolved.append(f"{rel_p}: {name} {ver_str}")
        except Exception:
            pass

    # 3. go.mod
    for go_mod in root_dir.glob("**/go.mod"):
        if should_skip_path(go_mod, root_dir, ignored):
            continue
        manifest_found = True
        rel_p = str(go_mod.relative_to(root_dir))
        try:
            _parse_go_mod(go_mod.read_text(encoding="utf-8", errors="ignore"), rel_p, add_dep)
        except Exception:
            pass

    # 4. Gemfile.lock
    for gem_lock in root_dir.glob("**/Gemfile.lock"):
        if should_skip_path(gem_lock, root_dir, ignored):
            continue
        manifest_found = True
        try:
            for line in gem_lock.read_text(encoding="utf-8", errors="ignore").splitlines():
                match = re.match(r"^\s{4}([a-zA-Z0-9_\-]+)\s+\(([0-9\.]+)\)", line)
                if match:
                    rel_p = str(gem_lock.relative_to(root_dir))
                    dependencies.append((match.group(1), match.group(2), "RubyGems", rel_p))
        except Exception:
            pass

    # 5. composer.json
    for comp_json in root_dir.glob("**/composer.json"):
        if should_skip_path(comp_json, root_dir, ignored):
            continue
        manifest_found = True
        try:
            data = json.loads(comp_json.read_text(encoding="utf-8", errors="ignore"))
            deps = {**data.get("require", {}), **data.get("require-dev", {})}
            for name, ver in deps.items():
                clean_ver = re.sub(r"^[^\d]*", "", str(ver))
                if clean_ver and "/" in name:
                    dependencies.append((name, clean_ver, "Packagist", str(comp_json.relative_to(root_dir))))
        except Exception:
            pass

    if unresolved_out is not None:
        unresolved_out.extend(unresolved)

    return dependencies, manifest_found


def run_local_scan(
    target_path: str,
    progress: Callable[[str], None] = lambda _: None,
    status_out: Optional[Dict[str, Any]] = None,
    offline: bool = False,
) -> List[Finding]:
    """Execute language-agnostic security assessment over a local folder or file."""
    root = Path(target_path).resolve()
    findings: List[Finding] = []

    if not root.exists():
        return findings

    progress("Collecting files and manifests")
    custom_ignored = parse_gitignore(root if root.is_dir() else root.parent)

    files_to_scan: List[Path] = []
    if root.is_file():
        files_to_scan.append(root)
        base_dir = root.parent
    else:
        base_dir = root
        for p in root.rglob("*"):
            if p.is_dir():
                continue
            if p.is_symlink():
                try:
                    p.resolve().relative_to(base_dir)
                except ValueError:
                    continue
            if should_skip_path(p, base_dir, custom_ignored):
                continue
            files_to_scan.append(p)

    progress(f"Analyzing filesystem & {len(files_to_scan)} files")

    for file_path in files_to_scan:
        rel_str = str(file_path.relative_to(base_dir))
        file_name = file_path.name

        # a) Exposed Sensitive Files
        if file_name in SENSITIVE_FILENAMES:
            sev, desc = SENSITIVE_FILENAMES[file_name]
            findings.append(
                create_code_finding(
                    scope="Sensitive File Exposure",
                    title=f"Exposed Sensitive File: {file_name}",
                    description=desc,
                    component=rel_str,
                    severity=sev,
                    snippet=f"File present at: {rel_str}",
                    remediation="Add file to .gitignore and rotate any contained secrets.",
                )
            )

        ext = file_path.suffix.lower()
        if ext in SENSITIVE_FILE_EXTENSIONS:
            sev, desc = SENSITIVE_FILE_EXTENSIONS[ext]
            findings.append(
                create_code_finding(
                    scope="Sensitive File Exposure",
                    title=f"Sensitive Key / Data File ({ext})",
                    description=desc,
                    component=rel_str,
                    severity=sev,
                    snippet=f"File present at: {rel_str}",
                    remediation="Avoid committing private key or database dump files into source control.",
                )
            )

        # Skip large files and binary files for content checks
        try:
            if file_path.stat().st_size > MAX_FILE_SIZE_BYTES or is_binary_file(file_path):
                continue
        except Exception:
            continue

        # b) Code contents check (secrets, insecure config, static injection)
        findings.extend(check_file_contents(file_path, rel_str))

    # c) Dependency vulnerability checks via OSV.dev
    progress("Checking dependencies against OSV.dev database")
    unsupported_found = sorted({
        p.name for p in files_to_scan if p.name in UNSUPPORTED_MANIFEST_NAMES
    })
    unresolved: List[str] = []
    dependencies, manifest_found = parse_manifests(
        base_dir, unresolved_out=unresolved, custom_ignored=custom_ignored
    )
    dep_status: Dict[str, Any] = {
        "status": "no_manifests",
        "checked": 0,
        "vulnerable": 0,
        "failed": 0,
        "invalid_responses": 0,
        "unresolved": len(unresolved),
        "unsupported_manifests": unsupported_found,
        "errors": [],
    }
    if dependencies and offline:
        dep_status["status"] = "offline"
        dep_status["unresolved"] = len(unresolved)
    elif dependencies:
        findings.extend(query_osv_batch(dependencies, status_out=dep_status))
        dep_status["unsupported_manifests"] = unsupported_found
        dep_status["unresolved"] = len(unresolved)
        if dep_status["status"] == "clean" and unresolved:
            dep_status["status"] = "incomplete"
    elif unsupported_found and not manifest_found:
        dep_status["status"] = "unsupported_manifest"
        findings.append(
            create_code_finding(
                scope="Dependency Vulnerabilities",
                title="Unsupported Dependency Manifests Found",
                description=(
                    "Detected dependency manifests not yet supported for automated resolution: "
                    + ", ".join(unsupported_found)
                ),
                component=str(base_dir),
                severity="Info",
                snippet="Unsupported manifests: " + ", ".join(unsupported_found),
                remediation="Review dependencies manually with an ecosystem-specific vulnerability scanner.",
            )
        )
    elif manifest_found:
        dep_status["status"] = "incomplete"
    else:
        findings.append(
            create_code_finding(
                scope="Dependency Vulnerabilities",
                title="No Dependency Manifests Found",
                description="No supported package manifests (requirements.txt, package.json, etc.) were found.",
                component=str(base_dir),
                severity="Info",
                snippet="Dependency vulnerability scan skipped.",
                remediation="Ensure project dependencies are declared in standard package manifests.",
            )
        )

    if status_out is not None:
        status_out.update(dep_status)

    return findings
