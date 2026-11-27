from __future__ import annotations

from collections.abc import Callable

import httpx
import respx

from tests.helpers import ids
from webshield.checks.methods import HTTPMethodsCheck
from webshield.context import ScanContext

URL = "https://example.test/"


async def test_safe_methods(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    route = respx_mock.options(URL).mock(
        return_value=httpx.Response(204, headers={"Allow": "GET, HEAD, OPTIONS, POST"})
    )
    assert await HTTPMethodsCheck().run(make_ctx()) == []
    assert route.call_count == 1


async def test_dangerous_methods(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.options(URL).mock(
        return_value=httpx.Response(
            200,
            headers={"Allow": "GET, TRACE, PUT", "Access-Control-Allow-Methods": "DELETE, CONNECT"},
        )
    )
    findings = await HTTPMethodsCheck().run(make_ctx())
    assert ids(findings) == {"METHOD-TRACE", "METHOD-PUT", "METHOD-DELETE", "METHOD-CONNECT"}
    delete = next(f for f in findings if f.id == "METHOD-DELETE")
    assert "Access-Control-Allow-Methods" in delete.evidence


async def test_no_allow_header(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.options(URL).mock(return_value=httpx.Response(405))
    assert await HTTPMethodsCheck().run(make_ctx()) == []


async def test_options_connection_error(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.options(URL).mock(side_effect=httpx.ReadTimeout("slow"))
    assert await HTTPMethodsCheck().run(make_ctx()) == []
