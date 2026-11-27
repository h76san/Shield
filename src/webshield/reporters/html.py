"""Standalone HTML report rendered with Jinja2."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from webshield import __version__
from webshield.models import ScanReport, Severity

_env = Environment(
    loader=PackageLoader("webshield", "reporters/templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def grade_class(grade: str) -> str:
    return {"A+": "a", "A": "a", "B": "b", "C": "c", "D": "d", "F": "f"}.get(grade, "na")


def render_html(reports: Sequence[ScanReport]) -> str:
    template = _env.get_template("report.html.j2")
    return template.render(
        reports=reports,
        severities=list(Severity),
        version=__version__,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        grade_class=grade_class,
    )
