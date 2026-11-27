from __future__ import annotations

from collections.abc import Callable

import httpx
import respx

from webshield.checks.cors import PROBE_ORIGIN, CORSCheck
from webshield.context import ScanContext
from webshield.models import Severity

URL = "https://example.test/"


def setup(
    respx_mock: respx.MockRouter, plain: dict[str, str], probe: dict[str, str] | None = None
) -> None:
    respx_mock.get(URL, headers={"Origin": PROBE_ORIGIN}).mock(
        return_value=httpx.Response(200, headers=probe if probe is not None else plain)
    )
    respx_mock.get(URL).mock(return_value=httpx.Response(200, headers=plain))


async def test_no_cors(respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]) -> None:
    setup(respx_mock, {})
    assert await CORSCheck().run(make_ctx()) == []


async def test_wildcard(respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]) -> None:
    setup(respx_mock, {"Access-Control-Allow-Origin": "*"})
    (f,) = await CORSCheck().run(make_ctx())
    assert (f.id, f.severity) == ("CORS-WILDCARD", Severity.LOW)


async def test_wildcard_with_credentials(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    setup(
        respx_mock, {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    )
    (f,) = await CORSCheck().run(make_ctx())
    assert (f.id, f.severity) == ("CORS-WILDCARD-CREDENTIALS", Severity.HIGH)


async def test_reflected_origin_with_credentials(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    setup(
        respx_mock,
        {},
        {"Access-Control-Allow-Origin": PROBE_ORIGIN, "Access-Control-Allow-Credentials": "true"},
    )
    (f,) = await CORSCheck().run(make_ctx())
    assert (f.id, f.severity) == ("CORS-REFLECTED-ORIGIN", Severity.HIGH)


async def test_reflected_origin_without_credentials(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    setup(respx_mock, {}, {"Access-Control-Allow-Origin": PROBE_ORIGIN})
    (f,) = await CORSCheck().run(make_ctx())
    assert f.severity is Severity.MEDIUM


async def test_null_origin(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    setup(respx_mock, {"Access-Control-Allow-Origin": "null"})
    (f,) = await CORSCheck().run(make_ctx())
    assert (f.id, f.severity) == ("CORS-NULL-ORIGIN", Severity.MEDIUM)


async def test_null_origin_only_on_probe(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    setup(
        respx_mock,
        {},
        {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"},
    )
    (f,) = await CORSCheck().run(make_ctx())
    assert (f.id, f.severity) == ("CORS-NULL-ORIGIN", Severity.HIGH)
