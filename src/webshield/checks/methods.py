"""Allowed HTTP methods (a single OPTIONS request)."""

from __future__ import annotations

import httpx

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

REFERENCE = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_"
    "Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"
)

DANGEROUS: dict[str, tuple[Severity, str]] = {
    "TRACE": (
        Severity.MEDIUM,
        "TRACE echoes the request back and can be abused for Cross-Site Tracing (XST) to "
        "read HttpOnly cookies or auth headers.",
    ),
    "TRACK": (Severity.MEDIUM, "TRACK is an IIS variant of TRACE with the same risks."),
    "PUT": (
        Severity.MEDIUM,
        "PUT may allow uploading or overwriting files on the server if not properly authenticated.",
    ),
    "DELETE": (
        Severity.MEDIUM,
        "DELETE may allow removing resources on the server if not properly authenticated.",
    ),
    "CONNECT": (Severity.LOW, "CONNECT may let the server be used as a proxy."),
}


def _split(value: str) -> list[str]:
    return [m.strip().upper() for m in value.split(",") if m.strip()]


class HTTPMethodsCheck(BaseCheck):
    name = "methods"
    title = "HTTP methods"
    description = "One OPTIONS request; flags TRACE, PUT, DELETE and similar methods if advertised."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            resp = await ctx.request("OPTIONS", ctx.target)
        except httpx.HTTPError:
            return []  # OPTIONS refused at the connection level: nothing advertised
        allow = _split(resp.headers.get("allow", ""))
        cors_methods = _split(resp.headers.get("access-control-allow-methods", ""))
        advertised = list(dict.fromkeys(allow + cors_methods))

        out: list[Finding] = []
        for method in advertised:
            if method not in DANGEROUS:
                continue
            sev, why = DANGEROUS[method]
            source = "Allow" if method in allow else "Access-Control-Allow-Methods"
            out.append(
                self.finding(
                    f"METHOD-{method}",
                    f"Potentially dangerous HTTP method enabled: {method}",
                    sev,
                    why + " (Advertised by the server; not actively exercised.)",
                    evidence=f"OPTIONS {ctx.target} -> {resp.status_code}; "
                    f"{source}: {resp.headers.get(source.lower(), '')}",
                    remediation=f"Disable {method} in the web server or application unless it "
                    "is required and protected by authentication.",
                    reference=REFERENCE,
                )
            )
        return out
