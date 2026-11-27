"""Core data models shared by checks, the scoring engine and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity of a finding, ordered from most to least serious."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank: higher means more severe (critical=4 ... info=0)."""
        return _RANKS[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"invalid severity {value!r} (expected one of: {valid})") from None

    def __str__(self) -> str:
        return self.value


_RANKS: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Finding:
    """A single observation produced by a check."""

    id: str
    title: str
    severity: Severity
    description: str
    evidence: str = ""
    remediation: str = ""
    reference: str = ""
    check: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class CheckResult:
    """The outcome of running one check against one target."""

    check: str
    title: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    duration: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "title": self.title,
            "error": self.error,
            "duration": round(self.duration, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanReport:
    """Everything known about one scanned target."""

    target: str
    final_url: str | None
    started_at: str
    duration: float
    version: str
    results: list[CheckResult] = field(default_factory=list)
    score: int | None = None
    grade: str = "N/A"
    error: str | None = None
    requests_made: int = 0

    @property
    def findings(self) -> list[Finding]:
        """All findings, most severe first."""
        items = [f for r in self.results for f in r.findings]
        return sorted(items, key=lambda f: (-f.severity.rank, f.check, f.id))

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def max_severity(self) -> Severity | None:
        found = self.findings
        return found[0].severity if found else None

    def grouped(self) -> dict[Severity, list[Finding]]:
        groups: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            groups[f.severity].append(f)
        return groups

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "started_at": self.started_at,
            "duration": round(self.duration, 3),
            "webshield_version": self.version,
            "requests_made": self.requests_made,
            "score": self.score,
            "grade": self.grade,
            "error": self.error,
            "summary": self.counts(),
            "checks": [r.to_dict() for r in self.results],
            "findings": [f.to_dict() for f in self.findings],
        }
