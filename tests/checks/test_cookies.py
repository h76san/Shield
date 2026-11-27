from __future__ import annotations

from collections.abc import Callable

import httpx
import respx

from webshield.checks.cookies import CookieCheck, parse_set_cookie
from webshield.context import ScanContext
from webshield.models import Severity

URL = "https://example.test/"


def page(*cookies: str) -> httpx.Response:
    return httpx.Response(200, headers=[("Set-Cookie", c) for c in cookies])


async def test_secure_cookie_is_clean(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(return_value=page("id=1; Path=/; Secure; HttpOnly; SameSite=Lax"))
    assert await CookieCheck().run(make_ctx()) == []


async def test_insecure_session_cookie(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(return_value=page("PHPSESSID=abc123; Path=/"))
    findings = {f.id: f for f in await CookieCheck().run(make_ctx())}
    assert set(findings) == {"COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY", "COOKIE-NO-SAMESITE"}
    assert findings["COOKIE-NO-HTTPONLY"].severity is Severity.MEDIUM  # sensitive name
    assert "abc123" not in findings["COOKIE-NO-SECURE"].evidence  # value redacted


async def test_non_sensitive_cookie_httponly_is_low(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(return_value=page("theme=dark; Secure; SameSite=Strict"))
    (f,) = await CookieCheck().run(make_ctx())
    assert f.id == "COOKIE-NO-HTTPONLY"
    assert f.severity is Severity.LOW


async def test_samesite_none_without_secure_over_http(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get("http://example.test/").mock(return_value=page("a=1; HttpOnly; SameSite=None"))
    ids = {f.id for f in await CookieCheck().run(make_ctx("http://example.test/"))}
    assert ids == {"COOKIE-SAMESITE-NONE-INSECURE"}  # no Secure finding over plain HTTP


async def test_cookies_from_redirects_are_included_once(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(
        return_value=httpx.Response(
            302, headers=[("Location", "/home"), ("Set-Cookie", "r=1; Secure; HttpOnly")]
        )
    )
    respx_mock.get("https://example.test/home").mock(
        return_value=page("r=1; Secure; HttpOnly", "x=2; Secure; HttpOnly; SameSite=Lax")
    )
    findings = await CookieCheck().run(make_ctx())
    assert [(f.id, f.title) for f in findings] == [
        ("COOKIE-NO-SAMESITE", "Cookie 'r' has no SameSite attribute")
    ]


def test_parse_set_cookie() -> None:
    c = parse_set_cookie("Name=Value; Secure; HTTPONLY; samesite=Strict; Max-Age=10")
    assert (c.name, c.secure, c.http_only, c.same_site) == ("Name", True, True, "Strict")
