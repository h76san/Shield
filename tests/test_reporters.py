from __future__ import annotations

import json

from rich.console import Console

from webshield.models import CheckResult, Finding, ScanReport, Severity
from webshield.reporters import render_html, render_json, render_markdown
from webshield.reporters.html import grade_class
from webshield.reporters.terminal import print_reports


def sample_report(target: str = "https://example.test/", error: str | None = None) -> ScanReport:
    findings = [
        Finding(
            "HDR-CSP-MISSING",
            "CSP missing",
            Severity.MEDIUM,
            "desc",
            "",
            "Add a CSP",
            "https://ref.test",
            "headers",
        ),
        Finding("TLS-CERT-INFO", "Cert info", Severity.INFO, "summary", "issuer=CA", "", "", "ssl"),
        Finding(
            "MIXED-ACTIVE",
            "Mixed <script> | pipe",
            Severity.HIGH,
            "d",
            "<script> http://x\nsecond",
            "fix",
            "",
            "mixed_content",
        ),
    ]
    return ScanReport(
        target=target,
        final_url=target,
        started_at="2026-01-01T00:00:00+00:00",
        duration=1.234,
        version="0.0.0",
        results=[
            CheckResult("headers", "Security headers", [findings[0]]),
            CheckResult("ssl", "SSL/TLS", [findings[1]]),
            CheckResult("mixed_content", "Mixed content", [findings[2]]),
            CheckResult("dns", "DNS", [], error="DNSLookupError: timeout"),
        ],
        score=72,
        grade="B",
        error=error,
        requests_made=5,
    )


def test_json_roundtrip() -> None:
    doc = json.loads(render_json([sample_report()]))
    assert doc["schema_version"] == 1
    (rep,) = doc["reports"]
    assert rep["grade"] == "B"
    assert rep["summary"] == {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1}
    assert [f["id"] for f in rep["findings"]] == [
        "MIXED-ACTIVE",
        "HDR-CSP-MISSING",
        "TLS-CERT-INFO",
    ]
    assert rep["findings"][0]["severity"] == "high"
    assert rep["checks"][3]["error"].startswith("DNSLookupError")


def test_markdown() -> None:
    md = render_markdown([sample_report(), sample_report("https://down.test/", error="boom")])
    assert "# WebShield security report" in md
    assert "**Grade:** B" in md
    assert "Mixed <script> \\| pipe" in md
    assert "<br>second" in md
    assert "`dns`: DNSLookupError" in md
    assert "Scan error:** boom" in md


def test_markdown_no_findings() -> None:
    rep = sample_report()
    rep.results = []
    assert "No findings" in render_markdown([rep])


def test_html_is_escaped_and_grouped() -> None:
    html = render_html([sample_report()])
    assert html.startswith("<!DOCTYPE html>")
    assert 'class="badge b"' in html
    assert "Mixed &lt;script&gt;" in html
    assert "<script> http://x" not in html
    assert html.index("high · 1") < html.index("medium · 1") < html.index("info · 1")
    assert "error: DNSLookupError" in html


def test_grade_class() -> None:
    assert grade_class("A+") == "a"
    assert grade_class("N/A") == "na"


def test_terminal_output() -> None:
    console = Console(record=True, width=140, color_system=None)
    print_reports(
        console, [sample_report(), sample_report("https://two.test/", error="unreachable")]
    )
    text = console.export_text()
    assert "WebShield" in text
    assert "72/100" in text
    assert "HIGH" in text
    assert "MIXED-ACTIVE" in text
    assert "TLS-CERT-INFO" not in text  # info hidden by default
    assert "informational finding(s) hidden" in text
    assert "could not complete" in text
    assert "Summary" in text
    assert "https://two.test/" in text
    assert "Scan error: unreachable" in text


def test_terminal_verbose_and_clean() -> None:
    console = Console(record=True, width=140, color_system=None)
    rep = sample_report()
    print_reports(console, [rep], verbose=True)
    assert "TLS-CERT-INFO" in console.export_text()

    clean = sample_report()
    clean.results = []
    console = Console(record=True, width=140, color_system=None)
    print_reports(console, [clean])
    assert "No issues found" in console.export_text()
