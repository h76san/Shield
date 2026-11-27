"""Base class for all checks.

Writing a new check is a matter of subclassing :class:`BaseCheck` inside the
``webshield.checks`` package - it is registered automatically::

    class MyCheck(BaseCheck):
        name = "my-check"
        title = "My check"
        description = "What it looks for."

        async def run(self, ctx: ScanContext) -> list[Finding]:
            page = await ctx.get_page()
            if "x-something" not in page.headers:
                return [self.finding("MY-001", "Something missing", Severity.LOW, ...)]
            return []
"""

from __future__ import annotations

import inspect
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, ClassVar

from webshield.models import Finding, Severity

if TYPE_CHECKING:
    from webshield.context import ScanContext

#: name -> check class. Populated by ``BaseCheck.__init_subclass__``.
REGISTRY: dict[str, type[BaseCheck]] = {}


class BaseCheck(ABC):
    """Abstract base for a passive check."""

    #: Short, unique, lowercase identifier used with ``--only``.
    name: ClassVar[str]
    #: Human readable title.
    title: ClassVar[str]
    #: One sentence describing what the check looks at.
    description: ClassVar[str] = ""

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if inspect.isabstract(cls):
            return
        name = getattr(cls, "name", None)
        if not name:
            raise TypeError(f"{cls.__name__} must define a non-empty 'name'")
        existing = REGISTRY.get(name)
        if existing is not None and existing.__qualname__ != cls.__qualname__:
            raise TypeError(f"duplicate check name {name!r} ({existing.__name__}, {cls.__name__})")
        REGISTRY[name] = cls

    @abstractmethod
    async def run(self, ctx: ScanContext) -> list[Finding]:
        """Inspect the target and return findings (empty list = all good)."""

    def finding(
        self,
        id: str,
        title: str,
        severity: Severity,
        description: str,
        *,
        evidence: str = "",
        remediation: str = "",
        reference: str = "",
    ) -> Finding:
        """Helper that builds a :class:`Finding` tagged with this check's name."""
        return Finding(
            id=id,
            title=title,
            severity=severity,
            description=description,
            evidence=evidence,
            remediation=remediation,
            reference=reference,
            check=self.name,
        )
