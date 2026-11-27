from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from tests.helpers import SECURE_HEADERS, ids
from webshield.checks.headers import SecurityHeadersCheck, parse_csp
from webshield.context import ScanContext
from webshield.models import Severity

URL = "https://example.test/"


async def run(
    respx_mock: respx.MockRouter,
    make_ctx: Callable[..., ScanContext],
    headers: dict[str, str],
    url: str = URL,
) -> set[str]:
    respx_mock.get(url).mock(return_value=httpx.Response(200, headers=headers))
    return ids(await SecurityHeadersCheck().run(make_ctx(url)))


async def test_all_good(respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]) -> None:
    assert await run(respx_mock, make_ctx, SECURE_HEADERS) == set()


async def test_everything_missing(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    found = await run(respx_mock, make_ctx, {})
    assert found == {
        "HDR-HSTS-MISSING",
        "HDR-CSP-MISSING",
        "HDR-CLICKJACKING",
        "HDR-XCTO-MISSING",
        "HDR-REFERRER-MISSING",
        "HDR-PERMISSIONS-MISSING",
        "HDR-COOP-MISSING",
        "HDR-CORP-MISSING",
    }


async def test_no_hsts_check_over_http(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    found = await run(respx_mock, make_ctx, {}, url="http://example.test/")
    assert "HDR-HSTS-MISSING" not in found


@pytest.mark.parametrize(
    ("hsts", "expected"),
    [
        ("max-age=300; includeSubDomains; preload", {"HDR-HSTS-SHORT", "HDR-HSTS-PRELOAD-INVALID"}),
        ("max-age=31536000", {"HDR-HSTS-NO-SUBDOMAINS", "HDR-HSTS-NO-PRELOAD"}),
        ("includeSubDomains", {"HDR-HSTS-INVALID"}),
        ('max-age="31536000"; includeSubDomains; preload', set()),
    ],
)
async def test_hsts_variants(
    respx_mock: respx.MockRouter,
    make_ctx: Callable[..., ScanContext],
    hsts: str,
    expected: set[str],
) -> None:
    headers = {**SECURE_HEADERS, "Strict-Transport-Security": hsts}
    assert await run(respx_mock, make_ctx, headers) == expected


@pytest.mark.parametrize(
    ("csp", "expected"),
    [
        (
            "default-src 'self' 'unsafe-inline' 'unsafe-eval'; object-src 'none'; "
            "frame-ancestors 'self'",
            {"HDR-CSP-UNSAFE-INLINE", "HDR-CSP-UNSAFE-EVAL"},
        ),
        (
            "script-src 'unsafe-inline' 'nonce-abc'; object-src 'none'; frame-ancestors 'self'",
            set(),
        ),
        ("script-src * https:; object-src 'none'; frame-ancestors 'self'", {"HDR-CSP-WILDCARD"}),
        ("img-src 'self'; frame-ancestors 'self'", {"HDR-CSP-NO-SCRIPT-SRC"}),
        ("script-src 'self'; frame-ancestors 'self'", {"HDR-CSP-NO-OBJECT-SRC"}),
    ],
)
async def test_csp_variants(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext], csp: str, expected: set[str]
) -> None:
    headers = {**SECURE_HEADERS, "Content-Security-Policy": csp}
    assert await run(respx_mock, make_ctx, headers) == expected


@pytest.mark.parametrize(
    ("xfo", "expected"),
    [("DENY", set()), ("sameorigin", set()), ("ALLOW-FROM https://a.test", {"HDR-XFO-INVALID"})],
)
async def test_x_frame_options(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext], xfo: str, expected: set[str]
) -> None:
    headers = {
        **SECURE_HEADERS,
        "Content-Security-Policy": "default-src 'self'; object-src 'none'",
        "X-Frame-Options": xfo,
    }
    assert await run(respx_mock, make_ctx, headers) == expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Referrer-Policy": "no-referrer, unsafe-url"}, {"HDR-REFERRER-UNSAFE"}),
        ({"Referrer-Policy": "no-referrer-when-downgrade"}, {"HDR-REFERRER-UNSAFE"}),
        ({"X-Content-Type-Options": "sniff"}, {"HDR-XCTO-MISSING"}),
        ({"Cross-Origin-Opener-Policy": "unsafe-none"}, {"HDR-COOP-UNSAFE"}),
    ],
)
async def test_misc_headers(
    respx_mock: respx.MockRouter,
    make_ctx: Callable[..., ScanContext],
    headers: dict[str, str],
    expected: set[str],
) -> None:
    assert await run(respx_mock, make_ctx, {**SECURE_HEADERS, **headers}) == expected


async def test_unsafe_url_is_medium(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(
        return_value=httpx.Response(
            200, headers={**SECURE_HEADERS, "Referrer-Policy": "unsafe-url"}
        )
    )
    (finding,) = await SecurityHeadersCheck().run(make_ctx())
    assert finding.severity is Severity.MEDIUM
    assert finding.check == "headers"
    assert finding.reference.startswith("https://developer.mozilla.org")


def test_parse_csp() -> None:
    policy = parse_csp("default-src 'self'; ; SCRIPT-SRC a b; script-src c")
    assert policy == {"default-src": ["'self'"], "script-src": ["a", "b"]}
