from __future__ import annotations

import httpx
import respx

from tests.conftest import FakeDNS, make_tls
from tests.helpers import SECURE_HEADERS
from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity
from webshield.scanner import scan_target, scan_targets
from webshield.tls import TLSInfo


async def _probe(host: str, port: int, timeout: float) -> TLSInfo:
    return make_tls(host=host)


def mock_site(respx_mock: respx.MockRouter, host: str = "example.test") -> None:
    base = f"https://{host}"
    respx_mock.get(f"http://{host}/").mock(
        return_value=httpx.Response(301, headers={"Location": base + "/"})
    )
    respx_mock.get(base + "/").mock(
        return_value=httpx.Response(200, headers=SECURE_HEADERS, text="<p>hi</p>")
    )
    respx_mock.options(base + "/").mock(return_value=httpx.Response(204, headers={"Allow": "GET"}))
    respx_mock.get(base + "/.well-known/security.txt").mock(
        return_value=httpx.Response(
            200,
            text="Contact: mailto:s@x\nExpires: 2099-01-01T00:00:00Z",
            headers={"Content-Type": "text/plain"},
        )
    )
    respx_mock.get(base + "/robots.txt").mock(return_value=httpx.Response(404))


def dns_for(host: str) -> FakeDNS:
    return FakeDNS(
        {
            (host, "TXT"): ["v=spf1 -all"],
            (f"_dmarc.{host}", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@x"],
            (host, "CAA"): ['0 issue "ca.test"'],
        }
    )


async def test_full_scan_of_hardened_site(respx_mock: respx.MockRouter) -> None:
    mock_site(respx_mock)
    report = await scan_target(
        "example.test", delay=0, tls_probe=_probe, dns_resolver=dns_for("example.test")
    )
    assert report.error is None
    assert all(r.error is None for r in report.results), [r.error for r in report.results]
    assert report.final_url == "https://example.test/"
    assert report.max_severity() is Severity.INFO
    assert (report.score, report.grade) == (100, "A+")
    # passive: a handful of requests only
    assert report.requests_made <= 7
    data = report.to_dict()
    assert data["grade"] == "A+"
    assert data["summary"]["info"] == len(report.findings)


async def test_unreachable_target(respx_mock: respx.MockRouter) -> None:
    respx_mock.route().mock(side_effect=httpx.ConnectError("no route"))
    report = await scan_target(
        "https://down.test",
        only=["headers", "dns"],
        delay=0,
        tls_probe=_probe,
        dns_resolver=FakeDNS(),
    )
    assert report.error is not None
    assert "ConnectError" in report.error
    assert report.score is None
    assert report.grade == "N/A"
    headers = next(r for r in report.results if r.check == "headers")
    assert headers.error is not None
    dns = next(r for r in report.results if r.check == "dns")
    assert dns.error is None
    assert dns.findings


async def test_crashing_check_is_isolated(respx_mock: respx.MockRouter) -> None:
    mock_site(respx_mock)

    class Boom(BaseCheck):
        name = "boom-scanner-test"
        title = "Boom"

        async def run(self, ctx: ScanContext) -> list[Finding]:
            raise RuntimeError("kaput")

    from webshield.checks.base import REGISTRY

    REGISTRY.pop("boom-scanner-test")
    report = await scan_target(
        "example.test", checks=[Boom()], delay=0, tls_probe=_probe, dns_resolver=FakeDNS()
    )
    (result,) = report.results
    assert result.error == "RuntimeError: kaput"
    assert report.score == 100


async def test_multiple_targets_keep_order(respx_mock: respx.MockRouter) -> None:
    for host in ("a.test", "b.test", "c.test"):
        mock_site(respx_mock, host)
    seen: list[str] = []
    reports = await scan_targets(
        ["c.test", "a.test", "b.test"],
        only=["headers"],
        on_done=lambda r: seen.append(r.target),
        delay=0,
        tls_probe=_probe,
        dns_resolver=FakeDNS(),
    )
    assert [r.target for r in reports] == ["https://c.test/", "https://a.test/", "https://b.test/"]
    assert sorted(seen) == sorted(r.target for r in reports)
