from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import respx
from typer.testing import CliRunner

from tests.test_reporters import sample_report
from tests.test_scanner import _probe, dns_for, mock_site
from webshield import __version__, cli, scanner
from webshield.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, app, exit_code
from webshield.models import Severity

runner = CliRunner()


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch, respx_mock: respx.MockRouter) -> respx.MockRouter:
    """Route the real scanner through respx + fake TLS/DNS."""
    mock_site(respx_mock)
    original = scanner.scan_targets

    async def patched(targets: list[str], **kwargs: Any) -> Any:
        kwargs.update(delay=0, tls_probe=_probe, dns_resolver=dns_for("example.test"))
        return await original(targets, **kwargs)

    monkeypatch.setattr(cli, "scan_targets", patched)
    return respx_mock


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_list_checks() -> None:
    result = runner.invoke(app, ["list-checks"])
    assert result.exit_code == 0
    for name in ("headers", "ssl", "cookies", "cors", "methods", "dns"):
        assert name in result.output


def test_scan_terminal(offline: respx.MockRouter) -> None:
    result = runner.invoke(app, ["scan", "example.test"])
    assert result.exit_code == EXIT_OK, result.output
    assert "A+" in result.output
    assert "Legal notice" in result.output  # first run


def test_disclaimer_only_once(offline: respx.MockRouter) -> None:
    runner.invoke(app, ["scan", "example.test", "--only", "headers"])
    second = runner.invoke(app, ["scan", "example.test", "--only", "headers"])
    assert "Legal notice" not in second.output


def test_scan_json_stdout(offline: respx.MockRouter) -> None:
    result = runner.invoke(
        app, ["scan", "https://example.test", "--format", "json", "--only", "headers,ssl"]
    )
    assert result.exit_code == EXIT_OK
    start = result.stdout.index("{")
    doc = json.loads(result.stdout[start:])
    assert [c["check"] for c in doc["reports"][0]["checks"]] == ["headers", "ssl"]


@pytest.mark.parametrize(
    ("name", "marker"),
    [("r.html", "<!DOCTYPE html>"), ("r.md", "# WebShield"), ("r.json", '"reports"')],
)
def test_scan_writes_file_by_extension(
    offline: respx.MockRouter, tmp_path: Path, name: str, marker: str
) -> None:
    target = tmp_path / "sub" / name
    result = runner.invoke(app, ["scan", "example.test", "-o", str(target)])
    assert result.exit_code == EXIT_OK, result.output
    assert marker in target.read_text(encoding="utf-8")
    assert "Report written" in result.output


def test_summary_md_is_appended(offline: respx.MockRouter, tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    summary.write_text("existing\n", encoding="utf-8")
    result = runner.invoke(
        app, ["scan", "example.test", "--only", "headers", "--summary-md", str(summary)]
    )
    assert result.exit_code == EXIT_OK
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("existing\n# WebShield security report")


def test_targets_file(offline: respx.MockRouter, tmp_path: Path) -> None:
    f = tmp_path / "targets.txt"
    f.write_text(
        "# my sites\nexample.test\n\nhttps://example.test/  # duplicate\n", encoding="utf-8"
    )
    result = runner.invoke(app, ["scan", "-f", str(f), "--format", "json", "--only", "headers"])
    assert result.exit_code == EXIT_OK
    doc = json.loads(result.stdout[result.stdout.index("{") :])
    assert len(doc["reports"]) == 1


def test_fail_on_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(targets: list[str], **kwargs: Any) -> Any:
        return [sample_report()]

    monkeypatch.setattr(cli, "scan_targets", fake)
    assert runner.invoke(app, ["scan", "x.test", "--fail-on", "high"]).exit_code == EXIT_FINDINGS
    assert runner.invoke(app, ["scan", "x.test", "--fail-on", "critical"]).exit_code == EXIT_OK
    assert runner.invoke(app, ["scan", "x.test"]).exit_code == EXIT_OK


@pytest.mark.parametrize(
    "args",
    [
        ["scan"],
        ["scan", "ftp://nope"],
        ["scan", "x.test", "--only", "bogus"],
        ["scan", "x.test", "--fail-on", "urgent"],
        ["scan", "-f", "does-not-exist.txt"],
        ["scan", "x.test", "-o", "report.txt", "--format", "terminal"],
    ],
)
def test_bad_usage(args: list[str]) -> None:
    result = runner.invoke(app, args)
    assert result.exit_code == 2


def test_exit_code_logic() -> None:
    ok, failed = sample_report(), sample_report(error="down")
    assert exit_code([failed], None) == EXIT_ERROR
    assert exit_code([ok, failed], Severity.HIGH) == EXIT_FINDINGS
    assert exit_code([ok], Severity.CRITICAL) == EXIT_OK
    ok.results = []
    assert exit_code([ok], Severity.INFO) == EXIT_OK


def test_main_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["webshield", "--version"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 0
