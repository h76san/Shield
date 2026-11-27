"""Shared fixtures. No test in this suite touches the real network:
HTTP goes through respx, TLS and DNS through in-memory fakes."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from webshield.context import ScanContext
from webshield.dnsutil import DNSLookupError
from webshield.tls import CertInfo, TLSConnectError, TLSInfo

TARGET = "https://example.test/"


def make_cert(
    *,
    days_left: int = 200,
    host: str = "example.test",
    self_signed: bool = False,
    issuer: str = "Test CA",
) -> CertInfo:
    now = datetime.now(timezone.utc)
    return CertInfo(
        subject=f"CN={host}",
        issuer=f"CN={host}" if self_signed else f"CN={issuer}",
        common_name=host,
        issuer_name=host if self_signed else issuer,
        not_before=now - timedelta(days=30),
        not_after=now + timedelta(days=days_left, hours=1),
        san=(host, f"*.{host}"),
        self_signed=self_signed,
    )


def make_tls(
    *,
    cert: CertInfo | None = None,
    verified: bool = True,
    verify_error: str | None = None,
    protocol: str = "TLSv1.3",
    legacy: dict[str, bool | None] | None = None,
    host: str = "example.test",
) -> TLSInfo:
    return TLSInfo(
        host=host,
        port=443,
        protocol=protocol,
        cipher="TLS_AES_256_GCM_SHA384",
        cert=cert if cert is not None else make_cert(host=host),
        verified=verified,
        verify_error=verify_error,
        legacy_protocols=legacy if legacy is not None else {"TLSv1.0": False, "TLSv1.1": False},
    )


class FakeDNS:
    """Dict-backed resolver: ``{("name", "TXT"): [...]}``; a value of
    ``DNSLookupError`` makes that lookup fail."""

    def __init__(self, records: dict[tuple[str, str], list[str] | type[Exception]] | None = None):
        self.records = records or {}
        self.queries: list[tuple[str, str]] = []

    async def __call__(self, name: str, rdtype: str) -> list[str]:
        self.queries.append((name, rdtype))
        value = self.records.get((name.lower(), rdtype.upper()), [])
        if isinstance(value, type) and issubclass(value, Exception):
            raise value(f"{rdtype} {name} failed")
        return list(value)


GOOD_DNS = {
    ("example.test", "TXT"): ["v=spf1 include:_spf.example.test -all"],
    ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.test"],
    ("example.test", "CAA"): ['0 issue "letsencrypt.org"'],
}


@pytest.fixture
def fake_dns() -> FakeDNS:
    return FakeDNS(dict(GOOD_DNS))


@pytest.fixture
def make_ctx(fake_dns: FakeDNS) -> Callable[..., ScanContext]:
    created: list[ScanContext] = []

    def factory(
        target: str = TARGET,
        *,
        tls: TLSInfo | Exception | None = None,
        dns: FakeDNS | None = None,
        **kwargs: object,
    ) -> ScanContext:
        tls_value: TLSInfo | Exception = tls if tls is not None else make_tls()

        async def probe(host: str, port: int, timeout: float) -> TLSInfo:
            if isinstance(tls_value, Exception):
                raise tls_value
            return tls_value

        ctx = ScanContext(
            target,
            delay=0,
            tls_probe=probe,
            dns_resolver=dns or fake_dns,
            **kwargs,  # type: ignore[arg-type]
        )
        created.append(ctx)
        return ctx

    return factory


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the first-run disclaimer marker out of the real home directory."""
    monkeypatch.setenv("WEBSHIELD_CONFIG_DIR", str(tmp_path / "config"))


__all__ = [
    "GOOD_DNS",
    "TARGET",
    "DNSLookupError",
    "FakeDNS",
    "TLSConnectError",
    "make_cert",
    "make_tls",
]
