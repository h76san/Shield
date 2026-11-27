"""DNS based email and certificate authority policies: SPF, DMARC and CAA."""

from __future__ import annotations

import ipaddress

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.dnsutil import DNSLookupError
from webshield.models import Finding, Severity

REF_SPF = "https://www.rfc-editor.org/rfc/rfc7208"
REF_DMARC = "https://www.rfc-editor.org/rfc/rfc7489"
REF_CAA = "https://www.rfc-editor.org/rfc/rfc8659"


def email_domain(host: str) -> str:
    """Domain whose mail policies apply to ``host`` (``www.`` stripped)."""
    host = host.lower().rstrip(".")
    return host[4:] if host.startswith("www.") and host.count(".") >= 2 else host


def parents(domain: str) -> list[str]:
    """``a.b.example.com`` -> ``[a.b.example.com, b.example.com, example.com]``."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)] or [domain]


def _tags(record: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in record.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k.strip().lower()] = v.strip()
    return out


class DNSEmailSecurityCheck(BaseCheck):
    name = "dns"
    title = "DNS email security"
    description = "SPF, DMARC and CAA records for the domain."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        try:
            ipaddress.ip_address(ctx.host)
        except ValueError:
            pass
        else:
            return []  # IP literal: no DNS policies to check
        domain = email_domain(ctx.host)
        out: list[Finding] = []
        for step in (self._spf, self._dmarc, self._caa):
            try:
                out += await step(ctx, domain)
            except DNSLookupError as exc:
                out.append(
                    self.finding(
                        "DNS-LOOKUP-FAILED",
                        "DNS lookup failed",
                        Severity.INFO,
                        "A DNS query failed, so this part of the check was skipped.",
                        evidence=str(exc),
                    )
                )
        return out

    # ------------------------------------------------------------------ SPF
    async def _spf(self, ctx: ScanContext, domain: str) -> list[Finding]:
        txt = await ctx.dns(domain, "TXT")
        spf = [r for r in txt if r.lower().startswith("v=spf1")]
        if not spf:
            return [
                self.finding(
                    "DNS-SPF-MISSING",
                    "No SPF record",
                    Severity.MEDIUM,
                    f"{domain} publishes no SPF record, so anyone can send mail that "
                    "appears to come from it.",
                    remediation="Publish a TXT record such as 'v=spf1 include:<your-mail-"
                    "provider> -all' (or 'v=spf1 -all' if the domain sends no mail).",
                    reference=REF_SPF,
                )
            ]
        if len(spf) > 1:
            return [
                self.finding(
                    "DNS-SPF-MULTIPLE",
                    "Multiple SPF records",
                    Severity.MEDIUM,
                    "More than one SPF record makes SPF evaluation fail (permerror).",
                    evidence="\n".join(spf),
                    remediation="Merge them into a single 'v=spf1' record.",
                    reference=REF_SPF,
                )
            ]
        record = spf[0]
        terms = record.lower().split()
        all_term = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
        if all_term in ("all", "+all"):
            return [
                self.finding(
                    "DNS-SPF-PASS-ALL",
                    "SPF allows any sender (+all)",
                    Severity.HIGH,
                    "'+all' authorises every server on the internet to send mail for the "
                    "domain, defeating SPF.",
                    evidence=record,
                    remediation="Replace '+all' with '-all' (or '~all').",
                    reference=REF_SPF,
                )
            ]
        if all_term == "?all":
            return [
                self.finding(
                    "DNS-SPF-NEUTRAL",
                    "SPF policy is neutral (?all)",
                    Severity.LOW,
                    "'?all' gives receivers no guidance for unauthorised senders.",
                    evidence=record,
                    remediation="Use '-all' (or '~all' while testing).",
                    reference=REF_SPF,
                )
            ]
        if all_term is None and not any(t.startswith("redirect=") for t in terms):
            return [
                self.finding(
                    "DNS-SPF-NO-ALL",
                    "SPF record has no 'all' mechanism",
                    Severity.LOW,
                    "Without a terminating 'all', unmatched senders get a neutral result.",
                    evidence=record,
                    remediation="End the record with '-all'.",
                    reference=REF_SPF,
                )
            ]
        if all_term == "~all":
            return [
                self.finding(
                    "DNS-SPF-SOFTFAIL",
                    "SPF uses softfail (~all)",
                    Severity.INFO,
                    "Softfail is common and acceptable when paired with an enforcing DMARC "
                    "policy; '-all' is stricter.",
                    evidence=record,
                    reference=REF_SPF,
                )
            ]
        return []

    # ------------------------------------------------------------------ DMARC
    async def _dmarc(self, ctx: ScanContext, domain: str) -> list[Finding]:
        record = None
        for name in parents(domain):
            txt = await ctx.dns(f"_dmarc.{name}", "TXT")
            found = [r for r in txt if r.lower().startswith("v=dmarc1")]
            if found:
                record = found[0]
                break
        if record is None:
            return [
                self.finding(
                    "DNS-DMARC-MISSING",
                    "No DMARC record",
                    Severity.MEDIUM,
                    f"_dmarc.{domain} has no DMARC policy, so receivers are not told to "
                    "reject spoofed mail and you get no abuse reports.",
                    remediation="Publish '_dmarc' TXT 'v=DMARC1; p=quarantine; "
                    "rua=mailto:dmarc@<domain>' and move to p=reject.",
                    reference=REF_DMARC,
                )
            ]
        tags = _tags(record)
        out: list[Finding] = []
        policy = tags.get("p", "").lower()
        if policy not in ("quarantine", "reject"):
            out.append(
                self.finding(
                    "DNS-DMARC-NONE",
                    f"DMARC policy is not enforcing (p={policy or 'missing'})",
                    Severity.LOW,
                    "With p=none, spoofed mail is still delivered; the policy only monitors.",
                    evidence=record,
                    remediation="Move to 'p=quarantine' and then 'p=reject' once reports "
                    "look clean.",
                    reference=REF_DMARC,
                )
            )
        if "rua" not in tags:
            out.append(
                self.finding(
                    "DNS-DMARC-NO-RUA",
                    "DMARC has no aggregate report address (rua)",
                    Severity.INFO,
                    "Without 'rua' you receive no visibility into who sends mail as you.",
                    evidence=record,
                    remediation="Add 'rua=mailto:dmarc-reports@<domain>'.",
                    reference=REF_DMARC,
                )
            )
        return out

    # ------------------------------------------------------------------ CAA
    async def _caa(self, ctx: ScanContext, domain: str) -> list[Finding]:
        for name in parents(ctx.host.lower().rstrip(".")):
            if await ctx.dns(name, "CAA"):
                return []
        return [
            self.finding(
                "DNS-CAA-MISSING",
                "No CAA record",
                Severity.LOW,
                "Any certificate authority may issue certificates for this domain. CAA "
                "restricts issuance to the CAs you actually use.",
                remediation=f"Publish e.g. '{domain}. CAA 0 issue \"letsencrypt.org\"'.",
                reference=REF_CAA,
            )
        ]
