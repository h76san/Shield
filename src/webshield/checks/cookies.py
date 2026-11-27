"""Cookie security attributes."""

from __future__ import annotations

import re
from dataclasses import dataclass

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

REFERENCE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#security"
SENSITIVE = re.compile(r"sess|sid|auth|token|jwt|login|csrf|xsrf|remember|user", re.IGNORECASE)


@dataclass(frozen=True)
class Cookie:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None
    raw: str


def parse_set_cookie(header: str) -> Cookie:
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        key, _, value = p.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return Cookie(
        name=name,
        secure="secure" in attrs,
        http_only="httponly" in attrs,
        same_site=attrs.get("samesite") or None,
        raw=header,
    )


def _redact(raw: str) -> str:
    """Hide the cookie value in evidence."""
    first, sep, rest = raw.partition(";")
    name, eq, _ = first.partition("=")
    return f"{name}{eq}<redacted>{sep}{rest}" if eq else raw


class CookieCheck(BaseCheck):
    name = "cookies"
    title = "Cookies"
    description = "Secure, HttpOnly and SameSite attributes on every Set-Cookie."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        page = await ctx.get_page()
        headers: list[str] = []
        for resp in [*page.history, page]:
            headers += resp.headers.get_list("set-cookie")
        https = str(page.url).startswith("https://")

        out: list[Finding] = []
        seen: set[str] = set()
        for raw in headers:
            c = parse_set_cookie(raw)
            if not c.name or c.name in seen:
                continue
            seen.add(c.name)
            sensitive = bool(SENSITIVE.search(c.name))
            evidence = f"Set-Cookie: {_redact(c.raw)}"
            if https and not c.secure:
                out.append(
                    self.finding(
                        "COOKIE-NO-SECURE",
                        f"Cookie '{c.name}' lacks the Secure flag",
                        Severity.MEDIUM,
                        "Without Secure the cookie is also sent over plain HTTP, where it "
                        "can be intercepted.",
                        evidence=evidence,
                        remediation="Add the 'Secure' attribute.",
                        reference=REFERENCE,
                    )
                )
            if not c.http_only:
                out.append(
                    self.finding(
                        "COOKIE-NO-HTTPONLY",
                        f"Cookie '{c.name}' lacks the HttpOnly flag",
                        Severity.MEDIUM if sensitive else Severity.LOW,
                        "JavaScript can read this cookie, so an XSS bug could steal it."
                        + (
                            " Its name suggests it holds session or auth data." if sensitive else ""
                        ),
                        evidence=evidence,
                        remediation="Add 'HttpOnly' unless client-side scripts really need it.",
                        reference=REFERENCE,
                    )
                )
            if c.same_site is None:
                out.append(
                    self.finding(
                        "COOKIE-NO-SAMESITE",
                        f"Cookie '{c.name}' has no SameSite attribute",
                        Severity.LOW,
                        "Browsers apply different defaults; an explicit SameSite value "
                        "protects against cross-site request forgery.",
                        evidence=evidence,
                        remediation="Add 'SameSite=Lax' (or 'Strict').",
                        reference=REFERENCE,
                    )
                )
            elif c.same_site.lower() == "none" and not c.secure:
                out.append(
                    self.finding(
                        "COOKIE-SAMESITE-NONE-INSECURE",
                        f"Cookie '{c.name}' uses SameSite=None without Secure",
                        Severity.MEDIUM,
                        "Browsers reject SameSite=None cookies that are not Secure, and the "
                        "cookie is exposed to cross-site requests.",
                        evidence=evidence,
                        remediation="Add 'Secure', or use 'SameSite=Lax'.",
                        reference=REFERENCE,
                    )
                )
        return out
