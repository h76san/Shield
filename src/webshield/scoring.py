"""Scoring engine: turns findings into a 0-100 score and a letter grade.

How the score is computed
-------------------------
Every target starts at **100** points. Each finding deducts points according to
its severity (``SEVERITY_WEIGHTS``)::

    critical  40
    high      20
    medium     8
    low        3
    info       0

To stop one noisy check (for example ten cookies all missing ``HttpOnly``) from
dominating the result, deductions are capped **per check** at
``PER_CHECK_CAP`` points. Critical findings are never capped.

Finally, the score is clamped to ``0..100`` and, if any *critical* finding is
present, the score is capped at ``CRITICAL_SCORE_CAP`` (which always maps to F).

Grades
------
The score maps to a grade using ``GRADE_THRESHOLDS`` (first match wins)::

    A+  >= 95   (and no finding above "low")
    A   >= 85
    B   >= 70
    C   >= 55
    D   >= 40
    F   <  40
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from webshield.models import Finding, Severity

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

PER_CHECK_CAP = 30
CRITICAL_SCORE_CAP = 39

GRADE_THRESHOLDS: list[tuple[int, str]] = [
    (95, "A+"),
    (85, "A"),
    (70, "B"),
    (55, "C"),
    (40, "D"),
    (0, "F"),
]


def compute_score(findings: Iterable[Finding]) -> int:
    """Return a 0-100 score for the given findings."""
    capped: dict[str, int] = defaultdict(int)
    uncapped = 0
    has_critical = False
    for f in findings:
        weight = SEVERITY_WEIGHTS[f.severity]
        if f.severity is Severity.CRITICAL:
            has_critical = True
            uncapped += weight
        else:
            capped[f.check or f.id] += weight

    penalty = uncapped + sum(min(v, PER_CHECK_CAP) for v in capped.values())
    score = max(0, min(100, 100 - penalty))
    if has_critical:
        score = min(score, CRITICAL_SCORE_CAP)
    return score


def grade_for(score: int, findings: Iterable[Finding] = ()) -> str:
    """Return the letter grade for ``score``.

    A+ additionally requires that no finding is more severe than ``low``.
    """
    worst = max((f.severity.rank for f in findings), default=0)
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            if grade == "A+" and worst > Severity.LOW.rank:
                continue
            return grade
    return "F"  # pragma: no cover - thresholds end at 0


def score_and_grade(findings: Iterable[Finding]) -> tuple[int, str]:
    items = list(findings)
    score = compute_score(items)
    return score, grade_for(score, items)
