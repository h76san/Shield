from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from tests.helpers import ids
from webshield.checks.wellknown import WellKnownFilesCheck
from webshield.context import ScanContext
from webshield.models import Severity

SEC = "https://example.test/.well-known/security.txt"
ROBOTS = "https://example.test/robots.txt"
TEXT = {"Content-Type": "text/plain"}

VALID = "Contact: mailto:security@example.test\nExpires: 2099-01-01T00:00:00Z\n"


def mock(
    respx_mock: respx.MockRouter, sec: httpx.Response, robots: httpx.Response | None = None
) -> None:
    respx_mock.get(SEC).mock(return_value=sec)
    respx_mock.get(ROBOTS).mock(return_value=robots or httpx.Response(404))


async def test_valid_security_txt(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    mock(respx_mock, httpx.Response(200, text=VALID, headers=TEXT))
    (f,) = await WellKnownFilesCheck().run(make_ctx())
    assert (f.id, f.severity) == ("SECTXT-PRESENT", Severity.INFO)
    assert "security@example.test" in f.evidence


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(404),
        httpx.Response(
            200, text="<!DOCTYPE html><html>soft 404</html>", headers={"Content-Type": "text/html"}
        ),
    ],
)
async def test_missing_security_txt(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext], response: httpx.Response
) -> None:
    mock(respx_mock, response)
    assert ids(await WellKnownFilesCheck().run(make_ctx())) == {"SECTXT-MISSING"}


async def test_security_txt_unreachable(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(SEC).mock(side_effect=httpx.ConnectError("boom"))
    respx_mock.get(ROBOTS).mock(side_effect=httpx.ConnectError("boom"))
    (f,) = await WellKnownFilesCheck().run(make_ctx())
    assert f.id == "SECTXT-MISSING"
    assert "boom" in f.evidence


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Expires: 2099-01-01T00:00:00Z", {"SECTXT-NO-CONTACT"}),
        ("Contact: https://example.test/report", {"SECTXT-NO-EXPIRES"}),
        ("Contact: x\nExpires: 2001-01-01T00:00:00Z", {"SECTXT-EXPIRED"}),
        ("Contact: x\nExpires: next year", {"SECTXT-BAD-EXPIRES"}),
        ("# comment only\nContact: x\nExpires: 2099-01-01", set()),
    ],
)
async def test_invalid_security_txt(
    respx_mock: respx.MockRouter,
    make_ctx: Callable[..., ScanContext],
    body: str,
    expected: set[str],
) -> None:
    mock(respx_mock, httpx.Response(200, text=body, headers=TEXT))
    found = ids(await WellKnownFilesCheck().run(make_ctx())) - {"SECTXT-PRESENT"}
    assert found == expected


async def test_security_txt_over_http(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get("http://example.test/.well-known/security.txt").mock(
        return_value=httpx.Response(200, text=VALID, headers=TEXT)
    )
    respx_mock.get("http://example.test/robots.txt").mock(return_value=httpx.Response(404))
    assert ids(await WellKnownFilesCheck().run(make_ctx("http://example.test/"))) == {
        "SECTXT-NOT-HTTPS"
    }


async def test_robots_paths_listed(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    robots = (
        "User-agent: *\nDisallow: /admin  # secret\nDisallow: /tmp\nDisallow:\nDisallow: /admin\n"
    )
    robots += "".join(f"Disallow: /p{i}\n" for i in range(30))
    mock(
        respx_mock,
        httpx.Response(200, text=VALID, headers=TEXT),
        httpx.Response(200, text=robots, headers=TEXT),
    )
    findings = {f.id: f for f in await WellKnownFilesCheck().run(make_ctx())}
    robots_f = findings["ROBOTS-DISALLOWED"]
    assert robots_f.severity is Severity.INFO
    assert "32 disallowed" in robots_f.title
    assert robots_f.evidence.startswith("/admin\n/tmp")
    assert "and 7 more" in robots_f.evidence


async def test_robots_without_disallow(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    mock(
        respx_mock,
        httpx.Response(200, text=VALID, headers=TEXT),
        httpx.Response(200, text="User-agent: *\nAllow: /", headers=TEXT),
    )
    assert "ROBOTS-DISALLOWED" not in ids(await WellKnownFilesCheck().run(make_ctx()))
