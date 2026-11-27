from __future__ import annotations

import pytest

from webshield.models import Finding, Severity
from webshield.scoring import (
    CRITICAL_SCORE_CAP,
    PER_CHECK_CAP,
    compute_score,
    grade_for,
    score_and_grade,
)


def f(sev: Severity, check: str = "c", fid: str = "X") -> Finding:
    return Finding(id=fid, title="t", severity=sev, description="d", check=check)


def test_no_findings_is_perfect() -> None:
    assert score_and_grade([]) == (100, "A+")


def test_info_findings_do_not_cost_points() -> None:
    assert compute_score([f(Severity.INFO)] * 10) == 100


def test_weights_are_applied() -> None:
    findings = [f(Severity.HIGH, "a"), f(Severity.MEDIUM, "b"), f(Severity.LOW, "c")]
    assert compute_score(findings) == 100 - 20 - 8 - 3


def test_per_check_cap() -> None:
    findings = [f(Severity.MEDIUM, "cookies")] * 20
    assert compute_score(findings) == 100 - PER_CHECK_CAP


def test_critical_caps_score_and_is_uncapped() -> None:
    score = compute_score([f(Severity.CRITICAL)])
    assert score == CRITICAL_SCORE_CAP
    assert grade_for(score) == "F"
    assert compute_score([f(Severity.CRITICAL)] * 3) == 0


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (100, "A+"),
        (95, "A+"),
        (94, "A"),
        (85, "A"),
        (70, "B"),
        (55, "C"),
        (40, "D"),
        (39, "F"),
        (0, "F"),
    ],
)
def test_grade_thresholds(score: int, grade: str) -> None:
    assert grade_for(score) == grade


def test_a_plus_requires_no_medium() -> None:
    assert grade_for(96, [f(Severity.MEDIUM)]) == "A"
    assert grade_for(96, [f(Severity.LOW)]) == "A+"


def test_severity_parse() -> None:
    assert Severity.parse(" HIGH ") is Severity.HIGH
    assert Severity.HIGH.rank > Severity.LOW.rank
    assert str(Severity.INFO) == "info"
    with pytest.raises(ValueError, match="invalid severity"):
        Severity.parse("urgent")
