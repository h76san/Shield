from __future__ import annotations

from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import pytest

from webshield.dnsutil import DNSLookupError, make_resolver


class _TXT:
    strings = (b"v=spf1 ", b"-all")


class _CAA:
    def to_text(self) -> str:
        return '0 issue "ca.test"'


def _patch(monkeypatch: pytest.MonkeyPatch, result: Any) -> None:
    async def fake_resolve(self: Any, name: str, rdtype: str) -> Any:
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake_resolve)


async def test_txt_strings_joined(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [_TXT()])
    assert await make_resolver()("example.test", "TXT") == ["v=spf1 -all"]


async def test_other_records_to_text(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [_CAA()])
    assert await make_resolver()("example.test", "CAA") == ['0 issue "ca.test"']


@pytest.mark.parametrize("exc", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
async def test_missing_is_empty(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    _patch(monkeypatch, exc)
    assert await make_resolver()("example.test", "TXT") == []


async def test_failure_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, dns.exception.Timeout())
    with pytest.raises(DNSLookupError, match="TXT lookup"):
        await make_resolver()("example.test", "TXT")
