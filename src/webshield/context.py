"""Per-target scan context shared by all checks.

The context owns the HTTP client and caches responses so checks can share
them. It also enforces the politeness rules: a hard request budget per target
and a minimum delay between consecutive requests.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from webshield.dnsutil import DNSResolver, make_resolver
from webshield.http import DEFAULT_TIMEOUT, MAX_REDIRECTS, build_client
from webshield.tls import TLSInfo, TLSProbe, probe_tls

#: Hard upper bound on HTTP requests sent to a single target (redirects included).
DEFAULT_REQUEST_BUDGET = 12
#: Minimum seconds between two consecutive requests to the same target.
DEFAULT_DELAY = 0.25


_Key = tuple[str, str, bool, tuple[tuple[str, str], ...]]


class RequestBudgetExceeded(Exception):
    """Raised when a check would exceed the per-target request budget."""


def normalize_target(target: str) -> str:
    """Add ``https://`` when no scheme is given and validate the URL."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a valid http(s) URL: {target!r}")
    if not parts.path:
        target = target + "/"
    return target


@dataclass
class ScanContext:
    """Everything a check needs to inspect one target."""

    target: str
    timeout: float = DEFAULT_TIMEOUT
    delay: float = DEFAULT_DELAY
    request_budget: int = DEFAULT_REQUEST_BUDGET
    client: httpx.AsyncClient | None = None
    tls_probe: TLSProbe = probe_tls
    dns_resolver: DNSResolver | None = None

    requests_made: int = field(default=0, init=False)
    _cache: dict[_Key, httpx.Response] = field(default_factory=dict, init=False, repr=False)
    _locks: dict[_Key, asyncio.Lock] = field(default_factory=dict, init=False, repr=False)
    _rate_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _last_request: float = field(default=0.0, init=False, repr=False)
    _page: httpx.Response | None = field(default=None, init=False, repr=False)
    _page_error: Exception | None = field(default=None, init=False, repr=False)
    _page_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _tls: TLSInfo | Exception | None = field(default=None, init=False, repr=False)
    _tls_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _owns_client: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.target = normalize_target(self.target)
        if self.dns_resolver is None:
            self.dns_resolver = make_resolver(timeout=min(self.timeout, 5.0))

    # ------------------------------------------------------------------ URL helpers
    @property
    def host(self) -> str:
        host = urlsplit(self.target).hostname
        assert host is not None
        return host

    @property
    def scheme(self) -> str:
        return urlsplit(self.target).scheme

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"

    @property
    def origin(self) -> str:
        p = urlsplit(self.target)
        return f"{p.scheme}://{p.netloc}"

    def url_for(self, path: str) -> str:
        return urljoin(self.origin + "/", path.lstrip("/"))

    # ------------------------------------------------------------------ HTTP
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> httpx.Response:
        """Send a (cached, rate-limited, budgeted) request.

        Identical requests made by different checks are only sent once.
        """
        key = (
            method.upper(),
            url,
            follow_redirects,
            tuple(sorted((headers or {}).items())),
        )
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key in self._cache:
                return self._cache[key]
            response = await self._send(method, url, headers, follow_redirects)
            self._cache[key] = response
            return response

    async def _send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        follow_redirects: bool,
    ) -> httpx.Response:
        if self.client is None:  # created lazily: checks without HTTP never pay for it
            self.client = build_client(timeout=self.timeout)
            self._owns_client = True
        history: list[httpx.Response] = []
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            await self._throttle()
            response = await self.client.request(method, current, headers=dict(headers or {}))
            if follow_redirects and response.is_redirect and "location" in response.headers:
                history.append(response)
                current = urljoin(str(response.url), response.headers["location"])
                continue
            response.history = history
            return response
        raise httpx.TooManyRedirects(
            f"exceeded {MAX_REDIRECTS} redirects", request=response.request
        )

    async def _throttle(self) -> None:
        async with self._rate_lock:
            if self.requests_made >= self.request_budget:
                raise RequestBudgetExceeded(
                    f"request budget of {self.request_budget} for {self.host} exhausted"
                )
            wait = self._last_request + self.delay - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self.requests_made += 1
            self._last_request = time.monotonic()

    async def get_page(self) -> httpx.Response:
        """GET the target (following redirects). Fetched once and shared."""
        async with self._page_lock:
            if self._page is None and self._page_error is None:
                try:
                    self._page = await self.request("GET", self.target, follow_redirects=True)
                except Exception as exc:
                    self._page_error = exc
            if self._page_error is not None:
                raise self._page_error
            assert self._page is not None
            return self._page

    async def fetch(self, path: str, **kwargs: object) -> httpx.Response:
        """GET a path relative to the target origin."""
        return await self.request("GET", self.url_for(path), **kwargs)  # type: ignore[arg-type]

    # ------------------------------------------------------------------ TLS / DNS
    async def get_tls(self, port: int = 443) -> TLSInfo:
        """Probe TLS once per scan and share the result."""
        async with self._tls_lock:
            if self._tls is None:
                try:
                    self._tls = await self.tls_probe(self.host, port, self.timeout)
                except Exception as exc:
                    self._tls = exc
            if isinstance(self._tls, Exception):
                raise self._tls
            return self._tls

    async def dns(self, name: str, rdtype: str) -> list[str]:
        assert self.dns_resolver is not None
        return await self.dns_resolver(name, rdtype)

    async def aclose(self) -> None:
        if self._owns_client and self.client is not None:
            await self.client.aclose()
