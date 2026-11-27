"""Headers that disclose server technology or versions."""

from __future__ import annotations

import re

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

REFERENCE = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_"
    "Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"
)

#: Headers that only exist to advertise the technology stack.
TECH_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-drupal-dynamic-cache",
    "x-runtime",
    "x-version",
    "x-backend-server",
    "x-server",
    "liferay-portal",
    "x-turbo-charged-by",
)

VERSION_RE = re.compile(r"\d+(\.\d+)+|/\d+")


class InformationDisclosureCheck(BaseCheck):
    name = "disclosure"
    title = "Information disclosure"
    description = "Server, X-Powered-By, X-AspNet-Version and similar headers revealing versions."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        page = await ctx.get_page()
        h = page.headers
        out: list[Finding] = []

        server = h.get("server")
        if server:
            if VERSION_RE.search(server):
                out.append(
                    self.finding(
                        "DISC-SERVER-VERSION",
                        "Server header discloses software version",
                        Severity.LOW,
                        "Exact version numbers help attackers pick known exploits for your "
                        "server software.",
                        evidence=f"Server: {server}",
                        remediation="Hide the version (e.g. 'server_tokens off' in nginx, "
                        "'ServerTokens Prod' in Apache, removeServerHeader in IIS).",
                        reference=REFERENCE,
                    )
                )
            else:
                out.append(
                    self.finding(
                        "DISC-SERVER",
                        "Server header reveals the server product",
                        Severity.INFO,
                        "The product name alone is low risk, but you may remove it entirely.",
                        evidence=f"Server: {server}",
                        remediation="Optionally remove or genericise the Server header.",
                        reference=REFERENCE,
                    )
                )

        for name in TECH_HEADERS:
            value = h.get(name)
            if value is None:
                continue
            pretty = "-".join(p.capitalize() for p in name.split("-"))
            versioned = bool(VERSION_RE.search(value))
            out.append(
                self.finding(
                    f"DISC-{name.upper().removeprefix('X-')}",
                    f"{pretty} header discloses technology" + (" and version" if versioned else ""),
                    Severity.LOW,
                    f"The {pretty} header advertises the framework or platform behind the "
                    "site, which makes targeted attacks easier.",
                    evidence=f"{pretty}: {value}",
                    remediation=f"Remove the {pretty} header in your application or reverse "
                    "proxy configuration.",
                    reference=REFERENCE,
                )
            )
        return out
