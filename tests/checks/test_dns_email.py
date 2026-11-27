from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.conftest import GOOD_DNS, FakeDNS
from tests.helpers import ids
from webshield.checks.dns_email import DNSEmailSecurityCheck, email_domain, parents
from webshield.context import ScanContext
from webshield.dnsutil import DNSLookupError
from webshield.models import Severity


async def run(
    make_ctx: Callable[..., ScanContext], records: dict, target: str = "https://example.test/"
) -> set[str]:  # type: ignore[type-arg]
    return ids(await DNSEmailSecurityCheck().run(make_ctx(target, dns=FakeDNS(records))))


async def test_all_good(make_ctx: Callable[..., ScanContext]) -> None:
    assert await run(make_ctx, GOOD_DNS) == set()


async def test_nothing_published(make_ctx: Callable[..., ScanContext]) -> None:
    assert await run(make_ctx, {}) == {"DNS-SPF-MISSING", "DNS-DMARC-MISSING", "DNS-CAA-MISSING"}


@pytest.mark.parametrize(
    ("spf", "expected"),
    [
        (["v=spf1 +all"], "DNS-SPF-PASS-ALL"),
        (["v=spf1 a mx all"], "DNS-SPF-PASS-ALL"),
        (["v=spf1 ?all"], "DNS-SPF-NEUTRAL"),
        (["v=spf1 mx"], "DNS-SPF-NO-ALL"),
        (["v=spf1 ~all"], "DNS-SPF-SOFTFAIL"),
        (["v=spf1 -all", "v=spf1 mx -all"], "DNS-SPF-MULTIPLE"),
    ],
)
async def test_spf_variants(
    make_ctx: Callable[..., ScanContext], spf: list[str], expected: str
) -> None:
    records = {**GOOD_DNS, ("example.test", "TXT"): [*spf, "google-site-verification=x"]}
    assert await run(make_ctx, records) == {expected}


async def test_spf_redirect_is_accepted(make_ctx: Callable[..., ScanContext]) -> None:
    records = {**GOOD_DNS, ("example.test", "TXT"): ["v=spf1 redirect=_spf.example.test"]}
    assert await run(make_ctx, records) == set()


async def test_dmarc_monitoring_only(make_ctx: Callable[..., ScanContext]) -> None:
    records = {**GOOD_DNS, ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=none"]}
    assert await run(make_ctx, records) == {"DNS-DMARC-NONE", "DNS-DMARC-NO-RUA"}


async def test_www_and_parent_lookups(make_ctx: Callable[..., ScanContext]) -> None:
    # www. is stripped for SPF/DMARC; CAA is inherited from the parent domain
    assert await run(make_ctx, GOOD_DNS, "https://www.example.test/") == set()
    dmarc_parent = {
        **GOOD_DNS,
        ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@y"],
    }
    records = {k: v for k, v in dmarc_parent.items() if k[0] != "example.test" or k[1] != "TXT"}
    records[("shop.example.test", "TXT")] = ["v=spf1 -all"]
    assert await run(make_ctx, records, "https://shop.example.test/") == set()


async def test_lookup_failure_is_info(make_ctx: Callable[..., ScanContext]) -> None:
    records = {**GOOD_DNS, ("example.test", "TXT"): DNSLookupError}
    ctx = make_ctx(dns=FakeDNS(records))
    findings = await DNSEmailSecurityCheck().run(ctx)
    assert [(f.id, f.severity) for f in findings] == [("DNS-LOOKUP-FAILED", Severity.INFO)]


async def test_ip_target_skipped(make_ctx: Callable[..., ScanContext]) -> None:
    assert await run(make_ctx, {}, "https://192.0.2.1/") == set()


def test_helpers() -> None:
    assert email_domain("www.example.com") == "example.com"
    assert email_domain("www.com") == "www.com"
    assert parents("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert parents("localhost") == ["localhost"]
