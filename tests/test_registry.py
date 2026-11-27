from __future__ import annotations

import pytest

from webshield.checks import all_checks, get_checks
from webshield.checks.base import REGISTRY, BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

EXPECTED = {
    "cookies",
    "cors",
    "disclosure",
    "dns",
    "headers",
    "methods",
    "mixed_content",
    "ssl",
    "wellknown",
}


def test_all_builtin_checks_registered() -> None:
    checks = all_checks()
    assert set(checks) >= EXPECTED
    for name, cls in checks.items():
        assert cls.name == name
        assert cls.title
        assert cls.description


def test_get_checks_subset_and_order() -> None:
    assert [c.name for c in get_checks(["ssl", "headers", "ssl"])] == ["ssl", "headers"]
    assert len(get_checks()) >= len(EXPECTED)


def test_unknown_check() -> None:
    with pytest.raises(KeyError, match="unknown check"):
        get_checks(["nope"])


def test_subclass_auto_registers_and_validates() -> None:
    class DemoCheck(BaseCheck):
        name = "demo-registry-test"
        title = "Demo"

        async def run(self, ctx: ScanContext) -> list[Finding]:
            return [self.finding("DEMO-1", "t", Severity.INFO, "d")]

    try:
        assert REGISTRY["demo-registry-test"] is DemoCheck
        f = DemoCheck().finding("X", "t", Severity.LOW, "d", evidence="e")
        assert f.check == "demo-registry-test"

        with pytest.raises(TypeError, match="non-empty 'name'"):

            class Nameless(BaseCheck):
                async def run(self, ctx: ScanContext) -> list[Finding]:
                    return []

        with pytest.raises(TypeError, match="duplicate"):

            class Dupe(BaseCheck):
                name = "headers"
                title = "x"

                async def run(self, ctx: ScanContext) -> list[Finding]:
                    return []
    finally:
        REGISTRY.pop("demo-registry-test", None)
