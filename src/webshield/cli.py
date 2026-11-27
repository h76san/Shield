"""WebShield command line interface."""

import asyncio
import contextlib
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from webshield import __version__
from webshield.checks import all_checks
from webshield.context import DEFAULT_DELAY, normalize_target
from webshield.disclaimer import DISCLAIMER, mark_shown, needs_disclaimer
from webshield.http import DEFAULT_TIMEOUT
from webshield.models import ScanReport, Severity
from webshield.reporters import EXTENSIONS, RENDERERS, OutputFormat
from webshield.reporters.terminal import print_reports
from webshield.scanner import scan_targets

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

app = typer.Typer(
    name="webshield",
    help="WebShield - passive website security scanner. "
    "Only scan sites you are authorised to test.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"webshield {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = False,
) -> None:
    """WebShield - passive website security scanner."""


def _read_targets(targets: list[str] | None, file: Path | None) -> list[str]:
    items = list(targets or [])
    if file is not None:
        try:
            text = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise typer.BadParameter(f"cannot read {file}: {exc}", param_hint="--file") from exc
        items += [
            line.split("#", 1)[0].strip()
            for line in text.splitlines()
            if line.split("#", 1)[0].strip()
        ]
    if not items:
        raise typer.BadParameter(
            "give at least one URL or --file targets.txt", param_hint="TARGETS"
        )
    normalized: list[str] = []
    for t in items:
        try:
            normalized.append(normalize_target(t))
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="TARGETS") from exc
    return list(dict.fromkeys(normalized))


def _threshold(value: str) -> Severity | None:
    if value.strip().lower() in ("none", "never", "off"):
        return None
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--fail-on") from exc


def _show_disclaimer() -> None:
    if needs_disclaimer():
        err.print(Panel(DISCLAIMER, title="[bold yellow]Legal notice[/]", border_style="yellow"))
        mark_shown()


def exit_code(reports: list[ScanReport], threshold: Severity | None) -> int:
    """Return the process exit code for the given reports.

    * 2 when every target failed to scan,
    * 1 when a finding at or above ``threshold`` exists,
    * 0 otherwise.
    """
    if reports and all(r.error for r in reports):
        return EXIT_ERROR
    if threshold is not None:
        for rep in reports:
            worst = rep.max_severity()
            if worst is not None and worst.rank >= threshold.rank:
                return EXIT_FINDINGS
    return EXIT_OK


@app.command()
def scan(
    targets: Annotated[
        list[str] | None, typer.Argument(help="URL(s) to scan. 'https://' is assumed if omitted.")
    ] = None,
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="File with one target per line ('#' starts a comment)."),
    ] = None,
    fmt: Annotated[
        OutputFormat | None,
        typer.Option(
            "--format", help="Output format. Defaults to the --output extension, else terminal."
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to this file.")
    ] = None,
    only: Annotated[
        str | None, typer.Option("--only", help="Comma separated checks to run (see list-checks).")
    ] = None,
    timeout: Annotated[
        float, typer.Option("--timeout", min=1.0, help="Per-request timeout in seconds.")
    ] = DEFAULT_TIMEOUT,
    delay: Annotated[
        float,
        typer.Option("--delay", min=0.0, help="Minimum seconds between requests to a target."),
    ] = DEFAULT_DELAY,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if a finding of this severity or worse exists "
            "(critical, high, medium, low, info, none).",
        ),
    ] = "none",
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show informational findings and descriptions.")
    ] = False,
    summary_md: Annotated[
        Path | None,
        typer.Option(
            "--summary-md",
            help="Also append a Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY).",
        ),
    ] = None,
) -> None:
    """Scan one or more websites with passive checks."""
    target_list = _read_targets(targets, file)
    threshold = _threshold(fail_on)
    selected = [c.strip() for c in only.split(",") if c.strip()] if only else None
    if selected:
        unknown = [c for c in selected if c not in all_checks()]
        if unknown:
            raise typer.BadParameter(
                f"unknown check(s): {', '.join(unknown)}. Run 'webshield list-checks'.",
                param_hint="--only",
            )
    if fmt is None:
        fmt = (
            EXTENSIONS.get(output.suffix.lower(), OutputFormat.terminal)
            if output
            else OutputFormat.terminal
        )
    if output is not None and fmt is OutputFormat.terminal:
        raise typer.BadParameter(
            "terminal output cannot be written to a file; use --format", param_hint="--format"
        )

    _show_disclaimer()

    done = 0

    def progress(rep: ScanReport) -> None:
        nonlocal done
        done += 1
        status.update(f"Scanned {done}/{len(target_list)}: {rep.target}")

    with err.status(f"Scanning {len(target_list)} target(s)...") as status:
        reports = asyncio.run(
            scan_targets(target_list, only=selected, timeout=timeout, delay=delay, on_done=progress)
        )

    if fmt is OutputFormat.terminal or output is not None:
        print_reports(out if fmt is OutputFormat.terminal else err, reports, verbose=verbose)
    if fmt is not OutputFormat.terminal:
        rendered = RENDERERS[fmt](reports)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            err.print(f"[green]Report written to[/] {output}")
        else:
            sys.stdout.write(rendered)
            sys.stdout.flush()
    if summary_md is not None:
        with summary_md.open("a", encoding="utf-8") as fh:
            fh.write(RENDERERS[OutputFormat.markdown](reports))

    raise typer.Exit(exit_code(reports, threshold))


@app.command("list-checks")
def list_checks() -> None:
    """List the available checks."""
    table = Table(title="WebShield checks", header_style="bold")
    table.add_column("Name", style="cyan", no_wrap=True)
    table.add_column("Title", style="bold")
    table.add_column("Description")
    for name, cls in all_checks().items():
        table.add_row(name, cls.title, cls.description)
    out.print(table)


def main() -> None:
    """Console-script entry point."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(encoding="utf-8", errors="replace")
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
