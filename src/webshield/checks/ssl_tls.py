"""SSL/TLS certificate, protocol versions and HTTP->HTTPS redirect."""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity
from webshield.tls import TLSConnectError, TLSInfo, hostname_matches

REF_TLS = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
REF_HSTS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"
)

EXPIRY_WARN_DAYS = 30
EXPIRY_CRITICAL_DAYS = 14


class SSLTLSCheck(BaseCheck):
    name = "ssl"
    title = "SSL/TLS"
    description = (
        "Certificate validity, expiry, issuer, hostname match, self-signed detection, "
        "legacy TLS 1.0/1.1 support and HTTP to HTTPS redirect."
    )

    async def run(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        port = urlsplit(ctx.target).port if ctx.is_https else None
        try:
            info = await ctx.get_tls(port or 443)
        except TLSConnectError as exc:
            out.append(
                self.finding(
                    "TLS-UNAVAILABLE",
                    "HTTPS is not available" if not ctx.is_https else "TLS handshake failed",
                    Severity.CRITICAL if ctx.is_https else Severity.HIGH,
                    "A TLS connection to the server could not be established, so traffic "
                    "cannot be protected in transit.",
                    evidence=str(exc),
                    remediation="Serve the site over HTTPS with a certificate from a trusted "
                    "CA (for example Let's Encrypt).",
                    reference=REF_TLS,
                )
            )
            info = None

        if info is not None:
            out += self._certificate(ctx.host, info)
            out += self._protocols(info)
        out += await self._redirect(ctx)
        return out

    # ------------------------------------------------------------------ certificate
    def _certificate(self, host: str, info: TLSInfo) -> list[Finding]:
        out: list[Finding] = []
        cert = info.cert
        if cert is None:
            return [
                self.finding(
                    "TLS-NO-CERT",
                    "No certificate presented",
                    Severity.HIGH,
                    "The server completed a handshake without presenting a certificate.",
                    remediation="Install a valid certificate for this hostname.",
                    reference=REF_TLS,
                )
            ]
        days = cert.days_left()
        summary = (
            f"subject={cert.common_name}; issuer={cert.issuer_name}; "
            f"expires={cert.not_after:%Y-%m-%d} ({days} days); protocol={info.protocol}; "
            f"cipher={info.cipher}"
        )
        out.append(
            self.finding(
                "TLS-CERT-INFO",
                f"Certificate issued by {cert.issuer_name}, expires in {days} days",
                Severity.INFO,
                "Summary of the certificate and negotiated connection.",
                evidence=summary,
                reference=REF_TLS,
            )
        )

        if cert.is_expired():
            out.append(
                self.finding(
                    "TLS-CERT-EXPIRED",
                    "Certificate has expired",
                    Severity.CRITICAL,
                    f"The certificate expired on {cert.not_after:%Y-%m-%d}. Browsers will "
                    "show a full-page security warning.",
                    evidence=summary,
                    remediation="Renew the certificate now and automate renewal (ACME).",
                    reference=REF_TLS,
                )
            )
        elif cert.not_yet_valid():
            out.append(
                self.finding(
                    "TLS-CERT-NOT-YET-VALID",
                    "Certificate is not yet valid",
                    Severity.HIGH,
                    f"The certificate is only valid from {cert.not_before:%Y-%m-%d}.",
                    evidence=summary,
                    remediation="Check the server clock and the certificate validity dates.",
                    reference=REF_TLS,
                )
            )
        elif days <= EXPIRY_CRITICAL_DAYS:
            out.append(
                self.finding(
                    "TLS-CERT-EXPIRING",
                    f"Certificate expires in {days} days",
                    Severity.HIGH,
                    "The certificate is about to expire.",
                    evidence=summary,
                    remediation="Renew the certificate and automate renewal (ACME).",
                    reference=REF_TLS,
                )
            )
        elif days <= EXPIRY_WARN_DAYS:
            out.append(
                self.finding(
                    "TLS-CERT-EXPIRING",
                    f"Certificate expires in {days} days",
                    Severity.MEDIUM,
                    "The certificate expires within a month.",
                    evidence=summary,
                    remediation="Plan renewal and make sure automatic renewal works.",
                    reference=REF_TLS,
                )
            )

        names = cert.san or (cert.common_name,)
        if not hostname_matches(host, names):
            out.append(
                self.finding(
                    "TLS-CERT-HOSTNAME",
                    "Certificate does not match the hostname",
                    Severity.HIGH,
                    f"The certificate is valid for {', '.join(names[:5])} but not for {host}.",
                    evidence=summary,
                    remediation="Issue a certificate whose Subject Alternative Names include "
                    "this hostname.",
                    reference=REF_TLS,
                )
            )

        if cert.self_signed:
            out.append(
                self.finding(
                    "TLS-CERT-SELF-SIGNED",
                    "Certificate is self-signed",
                    Severity.HIGH,
                    "Browsers do not trust self-signed certificates; users learn to click "
                    "through warnings, which enables man-in-the-middle attacks.",
                    evidence=summary,
                    remediation="Use a certificate from a publicly trusted CA.",
                    reference=REF_TLS,
                )
            )
        elif not info.verified and not cert.is_expired():
            out.append(
                self.finding(
                    "TLS-CERT-UNTRUSTED",
                    "Certificate chain is not trusted",
                    Severity.HIGH,
                    "The certificate could not be verified against the system trust store "
                    "(often a missing intermediate certificate).",
                    evidence=f"{info.verify_error}; {summary}",
                    remediation="Serve the full certificate chain including intermediates.",
                    reference=REF_TLS,
                )
            )
        return out

    # ------------------------------------------------------------------ protocols
    def _protocols(self, info: TLSInfo) -> list[Finding]:
        legacy = [v for v, ok in info.legacy_protocols.items() if ok]
        if not legacy:
            return []
        return [
            self.finding(
                "TLS-LEGACY-PROTOCOL",
                f"Deprecated protocol supported: {', '.join(legacy)}",
                Severity.MEDIUM,
                "TLS 1.0 and 1.1 were deprecated by RFC 8996 and lack modern cipher suites.",
                evidence=", ".join(
                    f"{v}={'yes' if ok else 'no'}" for v, ok in info.legacy_protocols.items()
                ),
                remediation="Disable TLS 1.0/1.1 and allow only TLS 1.2 and 1.3.",
                reference="https://datatracker.ietf.org/doc/html/rfc8996",
            )
        ]

    # ------------------------------------------------------------------ redirect
    async def _redirect(self, ctx: ScanContext) -> list[Finding]:
        parts = urlsplit(ctx.target)
        http_url = f"http://{parts.hostname}{parts.path or '/'}"
        try:
            resp = await ctx.request("GET", http_url)
        except httpx.HTTPError:
            return [
                self.finding(
                    "TLS-HTTP-CLOSED",
                    "Plain HTTP (port 80) is not reachable",
                    Severity.INFO,
                    "Port 80 did not answer. That is safe, but users typing the bare domain "
                    "may get a connection error instead of a redirect to HTTPS.",
                    evidence=http_url,
                    reference=REF_HSTS,
                )
            ]
        location = resp.headers.get("location", "")
        if resp.is_redirect and location.lower().startswith("https://"):
            return []
        return [
            self.finding(
                "TLS-NO-HTTPS-REDIRECT",
                "HTTP does not redirect to HTTPS",
                Severity.MEDIUM if ctx.is_https else Severity.HIGH,
                "Requests over plain HTTP are served without being redirected to HTTPS, so "
                "users can be kept on an unencrypted connection.",
                evidence=f"GET {http_url} -> {resp.status_code}"
                + (f" Location: {location}" if location else ""),
                remediation="Answer every HTTP request with a 301 redirect to the HTTPS URL "
                "and enable HSTS.",
                reference=REF_HSTS,
            )
        ]
