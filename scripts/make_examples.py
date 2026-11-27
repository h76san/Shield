"""Regenerate examples/ and docs/screenshot.svg from a live scan of example.com.

example.com is reserved by IANA for documentation, so scanning it is fine.

    python scripts/make_examples.py
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from rich.console import Console

from webshield.reporters import render_html, render_json, render_markdown
from webshield.reporters.terminal import print_reports
from webshield.scanner import scan_targets

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    reports = asyncio.run(scan_targets(["https://example.com"]))
    examples = ROOT / "examples"
    examples.mkdir(exist_ok=True)
    (examples / "report.json").write_text(render_json(reports), encoding="utf-8")
    (examples / "report.html").write_text(render_html(reports), encoding="utf-8")
    (examples / "report.md").write_text(render_markdown(reports), encoding="utf-8")

    console = Console(record=True, width=110, force_terminal=True, color_system="truecolor")
    console.print("[bold green]$[/] webshield scan https://example.com\n")
    print_reports(console, reports)
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    console.save_svg(str(docs / "screenshot.svg"), title="webshield scan https://example.com")
    print(f"grade={reports[0].grade} score={reports[0].score} requests={reports[0].requests_made}")


if __name__ == "__main__":
    main()
