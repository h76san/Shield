from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from tests.conftest import make_cert, make_tls
from tests.helpers import ids
from webshield.checks.ssl_tls import SSLTLSCheck
from webshield.context import ScanContext
from webshield.models import Severity
from webshield.tls import TLSConnectError

URL = "https://example.test/"
HTTP_URL = "http://example.test/"


def redirect_ok(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(HTTP_URL).mock(return_value=httpx.Response(301, headers={"Location": URL}))


async def test_healthy(respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]) -> None:
    redirect_ok(respx_mock)
    findings = await SSLTLSCheck().run(make_ctx())
    assert ids(findings) == {"TLS-CERT-INFO"}
    assert findings[0].severity is Severity.INFO
    assert "Test CA" in findings[0].title


@pytest.mark.parametrize(
    ("days", "fid", "sev"),
    [
        (-3, "TLS-CERT-EXPIRED", Severity.CRITICAL),
        (5, "TLS-CERT-EXPIRING", Severity.HIGH),
        (20, "TLS-CERT-EXPIRING", Severity.MEDIUM),
    ],
)
async def test_expiry(
    respx_mock: respx.MockRouter,
    make_ctx: Callable[..., ScanContext],
    days: int,
    fid: str,
    sev: Severity,
) -> None:
    redirect_ok(respx_mock)
    tls = make_tls(cert=make_cert(days_left=days), verified=days > 0)
    findings = await SSLTLSCheck().run(make_ctx(tls=tls))
    match = [f for f in findings if f.id == fid]
    assert match
    assert match[0].severity is sev


async def test_self_signed_and_hostname_mismatch(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    redirect_ok(respx_mock)
    tls = make_tls(
        cert=make_cert(host="other.test", self_signed=True),
        verified=False,
        verify_error="self-signed certificate",
    )
    found = ids(await SSLTLSCheck().run(make_ctx(tls=tls)))
    assert {"TLS-CERT-SELF-SIGNED", "TLS-CERT-HOSTNAME"} <= found
    assert "TLS-CERT-UNTRUSTED" not in found


async def test_untrusted_chain(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    redirect_ok(respx_mock)
    tls = make_tls(verified=False, verify_error="unable to get local issuer certificate")
    found = await SSLTLSCheck().run(make_ctx(tls=tls))
    untrusted = next(f for f in found if f.id == "TLS-CERT-UNTRUSTED")
    assert "local issuer" in untrusted.evidence


async def test_legacy_protocols(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    redirect_ok(respx_mock)
    tls = make_tls(legacy={"TLSv1.0": True, "TLSv1.1": None})
    found = await SSLTLSCheck().run(make_ctx(tls=tls))
    legacy = next(f for f in found if f.id == "TLS-LEGACY-PROTOCOL")
    assert legacy.severity is Severity.MEDIUM
    assert "TLSv1.0" in legacy.title
    assert "TLSv1.1" not in legacy.title


async def test_no_https_redirect(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(HTTP_URL).mock(return_value=httpx.Response(200))
    found = await SSLTLSCheck().run(make_ctx())
    f = next(f for f in found if f.id == "TLS-NO-HTTPS-REDIRECT")
    assert f.severity is Severity.MEDIUM
    assert "200" in f.evidence


async def test_redirect_to_http_location_is_flagged(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(HTTP_URL).mock(
        return_value=httpx.Response(302, headers={"Location": "http://example.test/login"})
    )
    assert "TLS-NO-HTTPS-REDIRECT" in ids(await SSLTLSCheck().run(make_ctx()))


async def test_port_80_closed(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(HTTP_URL).mock(side_effect=httpx.ConnectError("refused"))
    assert "TLS-HTTP-CLOSED" in ids(await SSLTLSCheck().run(make_ctx()))


async def test_tls_unavailable_on_https(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    redirect_ok(respx_mock)
    found = await SSLTLSCheck().run(make_ctx(tls=TLSConnectError("handshake failure")))
    f = next(f for f in found if f.id == "TLS-UNAVAILABLE")
    assert f.severity is Severity.CRITICAL


async def test_http_only_site(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(HTTP_URL).mock(return_value=httpx.Response(200))
    found = await SSLTLSCheck().run(make_ctx(HTTP_URL, tls=TLSConnectError("refused")))
    by_id = {f.id: f for f in found}
    assert by_id["TLS-UNAVAILABLE"].severity is Severity.HIGH
    assert by_id["TLS-NO-HTTPS-REDIRECT"].severity is Severity.HIGH


async def test_no_certificate(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    redirect_ok(respx_mock)
    tls = make_tls()
    object.__setattr__(tls, "cert", None)
    assert "TLS-NO-CERT" in ids(await SSLTLSCheck().run(make_ctx(tls=tls)))
