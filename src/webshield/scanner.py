"""Orchestrates the checks for one or more targets."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any

import httpx

from webshield import __version__
from webshield.checks import BaseCheck, get_checks
from webshield.context import ScanContext
from webshield.models import CheckResult, ScanReport
from webshield.scoring import score_and_grade


def _describe(exc: BaseException) -> str:
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


async def _run_check(check: BaseCheck, ctx: ScanContext) -> CheckResult:
    start = time.perf_counter()
    result = CheckResult(check=check.name, title=check.title)
    try:
        result.findings = await check.run(ctx)
    except Exception as exc:
        result.error = _describe(exc)
    result.duration = time.perf_counter() - start
    return result


async def scan_target(
    target: str,
    *,
    only: list[str] | None = None,
    checks: Sequence[BaseCheck] | None = None,
    **context_kwargs: Any,
) -> ScanReport:
    """Scan a single target and return its report.

    The page itself is fetched first; all checks then run concurrently and
    share the cached responses through the :class:`ScanContext`.
    """
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    selected = list(checks) if checks is not None else get_checks(only)
    ctx = ScanContext(target, **context_kwargs)
    report = ScanReport(
        target=ctx.target,
        final_url=None,
        started_at=started.isoformat(timespec="seconds"),
        duration=0.0,
        version=__version__,
    )
    try:
        try:
            page = await ctx.get_page()
            report.final_url = str(page.url)
        except (httpx.HTTPError, OSError) as exc:
            report.error = f"could not fetch {ctx.target}: {_describe(exc)}"

        report.results = list(await asyncio.gather(*(_run_check(c, ctx) for c in selected)))
    finally:
        await ctx.aclose()

    report.requests_made = ctx.requests_made
    report.duration = time.perf_counter() - t0
    if report.error is None:
        report.score, report.grade = score_and_grade(report.findings)
    return report


async def scan_targets(
    targets: Sequence[str],
    *,
    on_done: Callable[[ScanReport], None] | None = None,
    concurrency: int = 4,
    **kwargs: Any,
) -> list[ScanReport]:
    """Scan several targets with bounded concurrency, preserving input order."""
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(t: str) -> ScanReport:
        async with sem:
            rep = await scan_target(t, **kwargs)
            if on_done is not None:
                on_done(rep)
            return rep

    return list(await asyncio.gather(*(one(t) for t in targets)))
