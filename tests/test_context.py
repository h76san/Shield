from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from webshield import USER_AGENT
from webshield.context import RequestBudgetExceeded, ScanContext, normalize_target
from webshield.tls import TLSConnectError


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "https://example.com/"),
        ("http://example.com", "http://example.com/"),
        ("https://example.com/path?q=1", "https://example.com/path?q=1"),
    ],
)
def test_normalize_target(raw: str, expected: str) -> None:
    assert normalize_target(raw) == expected


@pytest.mark.parametrize("bad", ["ftp://example.com", "https://", "   "])
def test_normalize_rejects_bad_urls(bad: str) -> None:
    with pytest.raises(ValueError, match="not a valid"):
        normalize_target(bad)


async def test_page_is_cached_and_redirects_followed(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get("https://example.test/").mock(
        return_value=httpx.Response(301, headers={"Location": "/home"})
    )
    home = respx_mock.get("https://example.test/home").mock(return_value=httpx.Response(200))
    ctx = make_ctx()
    page = await ctx.get_page()
    again = await ctx.get_page()
    assert page is again
    assert str(page.url) == "https://example.test/home"
    assert len(page.history) == 1
    assert home.call_count == 1
    assert ctx.requests_made == 2
    assert home.calls.last.request.headers["user-agent"] == USER_AGENT
    await ctx.aclose()


async def test_page_error_is_cached(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    route = respx_mock.get("https://example.test/").mock(side_effect=httpx.ConnectError("boom"))
    ctx = make_ctx()
    for _ in range(2):
        with pytest.raises(httpx.ConnectError):
            await ctx.get_page()
    assert route.call_count == 1


async def test_request_budget(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(url__startswith="https://example.test/").mock(return_value=httpx.Response(200))
    ctx = make_ctx(request_budget=2)
    await ctx.fetch("/a")
    await ctx.fetch("/b")
    await ctx.fetch("/a")  # cached, free
    with pytest.raises(RequestBudgetExceeded):
        await ctx.fetch("/c")


async def test_too_many_redirects(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get("https://example.test/").mock(
        return_value=httpx.Response(302, headers={"Location": "/"})
    )
    ctx = make_ctx()
    with pytest.raises(httpx.TooManyRedirects):
        await ctx.request("GET", ctx.target, follow_redirects=True)


async def test_tls_result_and_error_cached(make_ctx: Callable[..., ScanContext]) -> None:
    ctx = make_ctx(tls=TLSConnectError("refused"))
    for _ in range(2):
        with pytest.raises(TLSConnectError):
            await ctx.get_tls()


def test_helpers(make_ctx: Callable[..., ScanContext]) -> None:
    ctx = make_ctx("http://example.test:8080/x")
    assert ctx.host == "example.test"
    assert not ctx.is_https
    assert ctx.origin == "http://example.test:8080"
    assert ctx.url_for("/robots.txt") == "http://example.test:8080/robots.txt"
