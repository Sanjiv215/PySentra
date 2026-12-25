"""Tests for CLI arguments, input validation, and server defaults."""

from pathlib import Path
from typing import Any

import pytest

from pysentra.cli import validate_port, validate_rate_limit, validate_target
from pysentra.dashboard.server import serve


def test_validate_target_url() -> None:
    assert validate_target("http://localhost:5000") == "http://localhost:5000"
    assert validate_target("https://example.com/app") == "https://example.com/app"
    with pytest.raises(Exception):
        validate_target("ftp://example.com")
    with pytest.raises(Exception):
        validate_target("http://")


def test_validate_target_local_path(tmp_path: Path) -> None:
    assert validate_target(".") == "."
    assert validate_target(str(tmp_path)) == str(tmp_path)
    with pytest.raises(Exception):
        validate_target("/nonexistent/path/that/does/not/exist")


def test_validate_rate_limit() -> None:
    assert validate_rate_limit("5") == 5.0
    assert validate_rate_limit("0.5") == 0.5
    with pytest.raises(Exception):
        validate_rate_limit("0")
    with pytest.raises(Exception):
        validate_rate_limit("-1")
    with pytest.raises(Exception):
        validate_rate_limit("invalid")


def test_validate_port() -> None:
    assert validate_port("80") == 80
    assert validate_port("8765") == 8765
    with pytest.raises(Exception):
        validate_port("0")
    with pytest.raises(Exception):
        validate_port("65536")
    with pytest.raises(Exception):
        validate_port("abc")


def test_serve_default_host_is_loopback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    bound_hosts = []

    class DummyApp:
        def run(self, host: str, port: int, debug: bool, use_reloader: bool) -> None:
            bound_hosts.append(host)

    monkeypatch.setattr("pysentra.dashboard.server.create_app", lambda _dir: DummyApp())
    serve(tmp_path, 8765)
    assert bound_hosts == ["127.0.0.1"]


def test_version_flag(capsys: pytest.CaptureFixture[Any]) -> None:
    from pysentra.cli import main
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "pysentra" in captured.out or "pysentra" in captured.err


@pytest.mark.parametrize("target", [
    "https://example.test:abc/", "https://example.test:65536/",
    "https://example.test:0/", "http://[bad-ipv6/", "https://@example.test/",
])
def test_validate_target_rejects_malformed_authority(target: str) -> None:
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        validate_target(target)


def test_scan_banner_never_displays_url_query_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[Any], tmp_path: Path
) -> None:
    from pysentra.cli import main

    target = "https://example.test/?token=synthetic-private-value"
    monkeypatch.setattr("pysentra.cli.run_scan", lambda *args, **kwargs: ([], tmp_path, {}))
    monkeypatch.setattr("pysentra.cli.find_free_port", lambda *args: 8765)
    monkeypatch.setattr("pysentra.cli.serve", lambda *args, **kwargs: None)
    main(["scan", target, "--i-am-authorized", "--no-open"])
    output = capsys.readouterr().out
    assert "synthetic-private-value" not in output
    assert "[REDACTED]" in output


def test_free_port_falls_back_after_last_legal_port(monkeypatch: pytest.MonkeyPatch) -> None:
    from pysentra.dashboard.server import find_free_port

    attempts = []

    class DummySocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def setsockopt(self, *args):
            pass

        def bind(self, addr):
            attempts.append(addr[1])
            if addr[1] != 0:
                raise OSError("busy")

        def getsockname(self):
            return ("127.0.0.1", 43210)

    monkeypatch.setattr("pysentra.dashboard.server.socket.socket", lambda *args: DummySocket())
    assert find_free_port("127.0.0.1", 65535) == 43210
    assert attempts == [65535, 0]


def test_scan_banner_redacts_known_secrets_in_url_path(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[Any], tmp_path: Path
) -> None:
    from pysentra.cli import main

    marker = "ghp_" + "Z" * 36
    target = f"https://fixture.test/{marker}"
    targets = []

    def fake_scan(actual_target, *args, **kwargs):
        targets.append(actual_target)
        return [], tmp_path, {}

    monkeypatch.setattr("pysentra.cli.run_scan", fake_scan)
    monkeypatch.setattr("pysentra.cli.find_free_port", lambda *args: 8765)
    monkeypatch.setattr("pysentra.cli.serve", lambda *args, **kwargs: None)
    main(["scan", target, "--i-am-authorized", "--no-open"])
    assert marker not in capsys.readouterr().out
    assert targets == [target]
