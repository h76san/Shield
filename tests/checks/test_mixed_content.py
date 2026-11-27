from __future__ import annotations

from collections.abc import Callable

import httpx
import respx

from webshield.checks.mixed_content import MixedContentCheck, collect_resources
from webshield.context import ScanContext
from webshield.models import Severity

URL = "https://example.test/"
HTML = {"Content-Type": "text/html"}

PAGE = """<!doctype html><html><head>
<script src="http://cdn.test/app.js"></script>
<link rel="stylesheet" href="http://cdn.test/style.css">
<link rel="icon" href="http://cdn.test/favicon.ico">
<link rel="canonical" href="http://example.test/">
<script src="https://cdn.test/safe.js"></script>
</head><body>
<img src="http://img.test/a.png" srcset="http://img.test/b.png 2x, /c.png 3x">
<iframe src="http://ads.test/"></iframe>
<a href="http://elsewhere.test/">plain links are fine</a>
<form action="http://example.test/login"></form>
</body></html>"""


async def test_mixed_content(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(return_value=httpx.Response(200, text=PAGE, headers=HTML))
    findings = {f.id: f for f in await MixedContentCheck().run(make_ctx())}
    assert set(findings) == {"MIXED-ACTIVE", "MIXED-PASSIVE", "MIXED-FORM"}
    assert findings["MIXED-ACTIVE"].severity is Severity.HIGH
    assert "3 reference(s)" in findings["MIXED-ACTIVE"].title
    assert "http://cdn.test/app.js" in findings["MIXED-ACTIVE"].evidence
    assert "3 reference(s)" in findings["MIXED-PASSIVE"].title  # icon + 2 images
    assert "canonical" not in findings["MIXED-PASSIVE"].evidence


async def test_clean_page(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get(URL).mock(
        return_value=httpx.Response(200, text='<script src="/a.js"></script>', headers=HTML)
    )
    assert await MixedContentCheck().run(make_ctx()) == []


async def test_skipped_for_http_and_non_html(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    respx_mock.get("http://example.test/").mock(
        return_value=httpx.Response(200, text=PAGE, headers=HTML)
    )
    assert await MixedContentCheck().run(make_ctx("http://example.test/")) == []
    respx_mock.get(URL).mock(
        return_value=httpx.Response(200, text=PAGE, headers={"Content-Type": "application/json"})
    )
    assert await MixedContentCheck().run(make_ctx()) == []


async def test_evidence_truncated(
    respx_mock: respx.MockRouter, make_ctx: Callable[..., ScanContext]
) -> None:
    body = "".join(f'<img src="http://img.test/{i}.png">' for i in range(20))
    respx_mock.get(URL).mock(return_value=httpx.Response(200, text=body, headers=HTML))
    (f,) = await MixedContentCheck().run(make_ctx())
    assert "and 5 more" in f.evidence


def test_collect_dedupes() -> None:
    items = collect_resources('<img src="http://a.test/x"><img src="http://a.test/x">')
    assert items == [("passive", "img", "http://a.test/x")]
