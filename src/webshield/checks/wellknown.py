"""security.txt (RFC 9116) and robots.txt."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

RFC9116 = "https://www.rfc-editor.org/rfc/rfc9116"
ROBOTS_REF = "https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt"
MAX_LISTED_PATHS = 25


def _looks_like_text(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("content-type", "").lower()
    body = resp.text.lstrip()[:200].lower()
    return not ctype.startswith("text/html") and not body.startswith(("<!doctype", "<html"))


def parse_fields(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields.setdefault(key.strip().lower(), []).append(value.strip())
    return fields


def _parse_date(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class WellKnownFilesCheck(BaseCheck):
    name = "wellknown"
    title = "security.txt & robots.txt"
    description = "Presence and validity of /.well-known/security.txt; robots.txt disallowed paths."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        return [*await self._security_txt(ctx), *await self._robots(ctx)]

    async def _security_txt(self, ctx: ScanContext) -> list[Finding]:
        url = ctx.url_for("/.well-known/security.txt")
        try:
            resp = await ctx.request("GET", url, follow_redirects=True)
        except httpx.HTTPError as exc:
            resp = None
            error = str(exc)
        else:
            error = ""

        if resp is None or resp.status_code != 200 or not _looks_like_text(resp):
            return [
                self.finding(
                    "SECTXT-MISSING",
                    "No security.txt file",
                    Severity.LOW,
                    "security.txt tells security researchers how to report vulnerabilities. "
                    "Without it, reports may never reach you.",
                    evidence=f"GET {url} -> "
                    + (str(resp.status_code) if resp is not None else error or "error"),
                    remediation="Publish /.well-known/security.txt with at least 'Contact:' "
                    "and 'Expires:' fields (see https://securitytxt.org).",
                    reference=RFC9116,
                )
            ]

        fields = parse_fields(resp.text)
        out: list[Finding] = []
        if not fields.get("contact"):
            out.append(
                self.finding(
                    "SECTXT-NO-CONTACT",
                    "security.txt has no Contact field",
                    Severity.LOW,
                    "'Contact' is required by RFC 9116.",
                    evidence=url,
                    remediation="Add e.g. 'Contact: mailto:security@example.com'.",
                    reference=RFC9116,
                )
            )
        expires = fields.get("expires", [])
        if not expires:
            out.append(
                self.finding(
                    "SECTXT-NO-EXPIRES",
                    "security.txt has no Expires field",
                    Severity.LOW,
                    "'Expires' is required by RFC 9116 so stale contact data is not trusted.",
                    evidence=url,
                    remediation="Add 'Expires:' with a date less than a year ahead.",
                    reference=RFC9116,
                )
            )
        else:
            dt = _parse_date(expires[0])
            if dt is None:
                out.append(
                    self.finding(
                        "SECTXT-BAD-EXPIRES",
                        "security.txt Expires is not a valid date",
                        Severity.LOW,
                        "Expires must be an ISO 8601 / RFC 3339 timestamp.",
                        evidence=f"Expires: {expires[0]}",
                        remediation="Use a value like '2027-01-01T00:00:00Z'.",
                        reference=RFC9116,
                    )
                )
            elif dt < datetime.now(timezone.utc):
                out.append(
                    self.finding(
                        "SECTXT-EXPIRED",
                        "security.txt has expired",
                        Severity.LOW,
                        f"The file expired on {dt:%Y-%m-%d}; researchers should treat it as stale.",
                        evidence=f"Expires: {expires[0]}",
                        remediation="Review the file and set a new Expires date.",
                        reference=RFC9116,
                    )
                )
        if not str(resp.url).startswith("https://"):
            out.append(
                self.finding(
                    "SECTXT-NOT-HTTPS",
                    "security.txt is not served over HTTPS",
                    Severity.LOW,
                    "RFC 9116 requires security.txt to be served over HTTPS.",
                    evidence=str(resp.url),
                    remediation="Serve the file over HTTPS.",
                    reference=RFC9116,
                )
            )
        if not out:
            contacts = ", ".join(fields.get("contact", []))
            out.append(
                self.finding(
                    "SECTXT-PRESENT",
                    "security.txt is present and valid",
                    Severity.INFO,
                    "A vulnerability disclosure contact is published.",
                    evidence=f"Contact: {contacts}",
                    reference=RFC9116,
                )
            )
        return out

    async def _robots(self, ctx: ScanContext) -> list[Finding]:
        url = ctx.url_for("/robots.txt")
        try:
            resp = await ctx.request("GET", url, follow_redirects=True)
        except httpx.HTTPError:
            return []
        if resp.status_code != 200 or not _looks_like_text(resp):
            return []
        paths: list[str] = []
        for line in resp.text.splitlines():
            key, _, value = line.split("#", 1)[0].partition(":")
            if key.strip().lower() == "disallow" and value.strip():
                paths.append(value.strip())
        paths = list(dict.fromkeys(paths))
        if not paths:
            return []
        shown = paths[:MAX_LISTED_PATHS]
        more = len(paths) - len(shown)
        return [
            self.finding(
                "ROBOTS-DISALLOWED",
                f"robots.txt lists {len(paths)} disallowed path(s)",
                Severity.INFO,
                "robots.txt is public. Disallowed paths are listed here for review only: "
                "make sure none of them rely on secrecy for protection.",
                evidence="\n".join(shown) + (f"\n... and {more} more" if more else ""),
                remediation="Protect sensitive areas with authentication, not robots.txt.",
                reference=ROBOTS_REF,
            )
        ]
