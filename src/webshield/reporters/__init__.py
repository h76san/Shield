"""Report renderers.

Each renderer takes a list of :class:`~webshield.models.ScanReport` and returns
a string, except the terminal renderer which prints with rich.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from enum import Enum

from webshield.models import ScanReport
from webshield.reporters.html import render_html
from webshield.reporters.json_report import render_json
from webshield.reporters.markdown import render_markdown


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"
    html = "html"


RENDERERS: dict[OutputFormat, Callable[[Sequence[ScanReport]], str]] = {
    OutputFormat.json: render_json,
    OutputFormat.markdown: render_markdown,
    OutputFormat.html: render_html,
}

EXTENSIONS: dict[str, OutputFormat] = {
    ".json": OutputFormat.json,
    ".md": OutputFormat.markdown,
    ".markdown": OutputFormat.markdown,
    ".html": OutputFormat.html,
    ".htm": OutputFormat.html,
}

__all__ = [
    "EXTENSIONS",
    "RENDERERS",
    "OutputFormat",
    "render_html",
    "render_json",
    "render_markdown",
]
