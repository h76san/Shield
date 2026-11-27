"""HTTP client factory."""

from __future__ import annotations

import ssl
from functools import lru_cache

import httpx

from webshield import USER_AGENT

DEFAULT_TIMEOUT = 10.0
DEFAULT_RETRIES = 2
MAX_REDIRECTS = 5


@lru_cache(maxsize=1)
def _ssl_context() -> ssl.SSLContext:
    # Loading the CA bundle is slow (especially on Windows); do it once per process.
    return httpx.create_ssl_context()


def build_client(
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    verify: bool = True,
) -> httpx.AsyncClient:
    """Create the shared async client used for every request of a scan.

    ``retries`` only applies to connection failures (DNS errors, refused or
    reset connections); HTTP responses are never retried, which keeps the
    number of requests per target small and predictable.
    """
    transport = httpx.AsyncHTTPTransport(
        retries=retries, verify=_ssl_context() if verify else False
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout),
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"},
        follow_redirects=False,
        max_redirects=MAX_REDIRECTS,
    )
