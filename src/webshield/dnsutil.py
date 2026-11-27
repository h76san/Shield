"""DNS helpers built on dnspython, behind a swappable :data:`DNSResolver`."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.resolver


class DNSLookupError(Exception):
    """Raised when a lookup fails for reasons other than "no such record"."""


DNSResolver = Callable[[str, str], Awaitable[list[str]]]


def make_resolver(timeout: float = 5.0) -> DNSResolver:
    """Return an async resolver ``(name, rdtype) -> list[str]``.

    TXT records are returned with their character-strings joined. A missing
    name or record type yields an empty list.
    """

    async def resolve(name: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
        try:
            answer = await resolver.resolve(name, rdtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise DNSLookupError(f"{rdtype} lookup for {name} failed: {exc}") from exc
        out: list[str] = []
        for rdata in answer:
            if rdtype.upper() == "TXT":
                out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
            else:
                out.append(rdata.to_text())
        return out

    return resolve
