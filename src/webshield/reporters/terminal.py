"""Colored terminal output with rich."""

from __future__ import annotations

from collections.abc import Sequence

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from webshield.models import ScanReport, Severity

SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

GRADE_STYLES = {
    "A+": "bold black on green",
    "A": "bold black on green",
    "B": "bold black on yellow",
    "C": "bold black on dark_orange",
    "D": "bold white on red",
    "F": "bold white on red",
}


def _summary(rep: ScanReport) -> Panel:
    grade = Text(f"  {rep.grade}  ", style=GRADE_STYLES.get(rep.grade, "bold white on grey37"))
    line = Text.assemble(
        grade,
        "  ",
        (f"{rep.score}/100" if rep.score is not None else "no score", "bold"),
        "   ",
        *[
            Text.assemble((f"{n} {sev}", SEVERITY_STYLES[Severity(sev)] if n else "dim"), "  ")
            for sev, n in rep.counts().items()
        ],
    )
    meta = Text(
        f"{rep.final_url or rep.target} · {rep.duration:.1f}s · {rep.requests_made} requests",
        style="dim",
    )
    body: list[Text] = [line, meta]
    if rep.error:
        body.append(Text(f"Scan error: {rep.error}", style="bold red"))
    return Panel(
        Group(*body),
        title=f"[bold]WebShield[/] · {rep.target}",
        title_align="left",
        border_style="blue",
    )


def _table(rep: ScanReport, verbose: bool) -> Table:
    table = Table(box=box.SIMPLE_HEAD, expand=True, show_lines=verbose, header_style="bold")
    table.add_column("Severity", no_wrap=True, width=9)
    table.add_column("Finding", ratio=3)
    table.add_column("Remediation", ratio=2)
    for f in rep.findings:
        if f.severity is Severity.INFO and not verbose:
            continue
        finding = Text(f.title, style="bold" if f.severity.rank >= 3 else "")
        finding.append(f"\n{f.id}", style="dim")
        if f.evidence:
            ev = f.evidence if verbose or len(f.evidence) <= 120 else f.evidence[:117] + "..."
            finding.append(f"\n{ev}", style="dim italic")
        if verbose and f.description:
            finding.append(f"\n{f.description}")
        table.add_row(
            Text(f.severity.value.upper(), style=SEVERITY_STYLES[f.severity]),
            finding,
            Text(f.remediation),
        )
    return table


def print_report(console: Console, rep: ScanReport, verbose: bool = False) -> None:
    console.print(_summary(rep))
    shown = [f for f in rep.findings if verbose or f.severity is not Severity.INFO]
    if shown:
        console.print(_table(rep, verbose))
    elif not rep.error:
        console.print("  [green]No issues found.[/]")
    hidden = len(rep.findings) - len(shown)
    if hidden:
        console.print(
            f"  [dim]{hidden} informational finding(s) hidden; use --verbose to show them.[/]"
        )
    for r in rep.results:
        if r.error and not rep.error:
            console.print(f"  [yellow]![/] check [bold]{r.check}[/] could not complete: {r.error}")
    console.print()


def print_reports(console: Console, reports: Sequence[ScanReport], verbose: bool = False) -> None:
    for rep in reports:
        print_report(console, rep, verbose)
    if len(reports) > 1:
        table = Table(title="Summary", box=box.SIMPLE_HEAD)
        table.add_column("Target")
        table.add_column("Grade", justify="center")
        table.add_column("Score", justify="right")
        for rep in reports:
            table.add_row(
                rep.target,
                Text(rep.grade, style=GRADE_STYLES.get(rep.grade, "")),
                str(rep.score) if rep.score is not None else "-",
            )
        console.print(table)
