from __future__ import annotations

from collections.abc import Callable

import httpx
import respx

from tests.helpers import ids
from webshield.checks.disclosure import InformationDisclosureCheck
from webshield.context import ScanContext
from webshield.models import Severity

URL = "https://example.test/"


async def test_versions_disclosed(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(
        return_value=httpx.Response(
            200,
            headers={
                "Server": "Apache/2.4.41 (Ubuntu)",
                "X-Powered-By": "PHP/7.4.3",
                "X-AspNet-Version": "4.0.30319",
            },
        )
    )
    findings = await InformationDisclosureCheck().run(make_ctx())
    assert ids(findings) == {"DISC-SERVER-VERSION", "DISC-POWERED-BY", "DISC-ASPNET-VERSION"}
    assert all(f.severity is Severity.LOW for f in findings)
    powered = next(f for f in findings if f.id == "DISC-POWERED-BY")
    assert "and version" in powered.title
    assert powered.evidence == "X-Powered-By: PHP/7.4.3"


async def test_server_without_version_is_info(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(return_value=httpx.Response(200, headers={"Server": "cloudflare"}))
    (f,) = await InformationDisclosureCheck().run(make_ctx())
    assert f.id == "DISC-SERVER"
    assert f.severity is Severity.INFO


async def test_clean(respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]) -> None:
    respx_mock.get(URL).mock(return_value=httpx.Response(200))
    assert await InformationDisclosureCheck().run(make_ctx()) == []
