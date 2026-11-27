"""Security response headers."""

from __future__ import annotations

import re

import httpx

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
HSTS_PRELOAD_MAX_AGE = 31_536_000  # 1 year


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header into ``{directive: [sources]}`` (first wins, per spec)."""
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        policy.setdefault(name, list(tokens[1:]))
    return policy


def _is_wildcard_source(src: str) -> bool:
    s = src.lower().strip("'")
    return s in ("*", "http:", "https:", "data:") or bool(
        re.fullmatch(r"(https?://)?\*(:\d+|:\*)?", s)
    )


class SecurityHeadersCheck(BaseCheck):
    name = "headers"
    title = "Security headers"
    description = (
        "HSTS, CSP, clickjacking protection, X-Content-Type-Options, Referrer-Policy, "
        "Permissions-Policy, COOP and CORP."
    )

    async def run(self, ctx: ScanContext) -> list[Finding]:
        page = await ctx.get_page()
        h = page.headers
        https = str(page.url).startswith("https://")
        findings: list[Finding] = []
        if https:
            findings += self._hsts(h)
        csp = h.get("content-security-policy")
        findings += self._csp(csp)
        findings += self._framing(h, parse_csp(csp) if csp else {})
        findings += self._simple(h)
        return findings

    # ------------------------------------------------------------------ HSTS
    def _hsts(self, h: httpx.Headers) -> list[Finding]:
        ref = MDN + "Strict-Transport-Security"
        value = h.get("strict-transport-security")
        if not value:
            return [
                self.finding(
                    "HDR-HSTS-MISSING",
                    "Strict-Transport-Security header missing",
                    Severity.MEDIUM,
                    "Without HSTS, browsers may connect over plain HTTP first, allowing "
                    "SSL-stripping attacks on the first request.",
                    remediation="Send 'Strict-Transport-Security: max-age=31536000; "
                    "includeSubDomains' on every HTTPS response.",
                    reference=ref,
                )
            ]
        out: list[Finding] = []
        directives = {
            k.strip().lower(): v.strip().strip('"')
            for k, _, v in (d.partition("=") for d in value.split(";"))
            if k.strip()
        }
        try:
            max_age = int(directives.get("max-age", ""))
        except ValueError:
            max_age = -1
        if max_age < 0:
            out.append(
                self.finding(
                    "HDR-HSTS-INVALID",
                    "Strict-Transport-Security has no valid max-age",
                    Severity.MEDIUM,
                    "Browsers ignore an HSTS header without a valid max-age directive.",
                    evidence=value,
                    remediation="Use 'max-age=31536000; includeSubDomains'.",
                    reference=ref,
                )
            )
            return out
        if max_age < HSTS_MIN_MAX_AGE:
            out.append(
                self.finding(
                    "HDR-HSTS-SHORT",
                    "HSTS max-age is too short",
                    Severity.LOW,
                    f"max-age={max_age} is below the recommended minimum of "
                    f"{HSTS_MIN_MAX_AGE} seconds (180 days).",
                    evidence=value,
                    remediation="Increase max-age to at least 31536000 (one year).",
                    reference=ref,
                )
            )
        if "includesubdomains" not in directives:
            out.append(
                self.finding(
                    "HDR-HSTS-NO-SUBDOMAINS",
                    "HSTS does not include subdomains",
                    Severity.INFO,
                    "Subdomains are not covered by the HSTS policy and could be reached "
                    "over plain HTTP.",
                    evidence=value,
                    remediation="Add 'includeSubDomains' once all subdomains support HTTPS.",
                    reference=ref,
                )
            )
        if "preload" not in directives:
            out.append(
                self.finding(
                    "HDR-HSTS-NO-PRELOAD",
                    "HSTS preload not enabled",
                    Severity.INFO,
                    "The site is not marked for inclusion in browser HSTS preload lists, so "
                    "the very first visit is still unprotected.",
                    evidence=value,
                    remediation="Add 'preload' (requires max-age >= 31536000 and "
                    "includeSubDomains) and submit the domain at https://hstspreload.org.",
                    reference="https://hstspreload.org/",
                )
            )
        elif max_age < HSTS_PRELOAD_MAX_AGE or "includesubdomains" not in directives:
            out.append(
                self.finding(
                    "HDR-HSTS-PRELOAD-INVALID",
                    "HSTS preload requirements not met",
                    Severity.LOW,
                    "'preload' is set but preload lists require max-age >= 31536000 and "
                    "includeSubDomains.",
                    evidence=value,
                    remediation="Use 'max-age=31536000; includeSubDomains; preload'.",
                    reference="https://hstspreload.org/",
                )
            )
        return out

    # ------------------------------------------------------------------ CSP
    def _csp(self, value: str | None) -> list[Finding]:
        ref = MDN + "Content-Security-Policy"
        if not value:
            return [
                self.finding(
                    "HDR-CSP-MISSING",
                    "Content-Security-Policy header missing",
                    Severity.MEDIUM,
                    "A CSP is the most effective defence-in-depth against cross-site "
                    "scripting (XSS) and data injection.",
                    remediation="Start with \"Content-Security-Policy: default-src 'self'; "
                    "object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" and relax "
                    "it as needed (try Content-Security-Policy-Report-Only first).",
                    reference=ref,
                )
            ]
        policy = parse_csp(value)
        script = policy.get("script-src", policy.get("default-src"))
        out: list[Finding] = []
        if script is None:
            out.append(
                self.finding(
                    "HDR-CSP-NO-SCRIPT-SRC",
                    "CSP does not restrict scripts",
                    Severity.LOW,
                    "Neither 'script-src' nor 'default-src' is defined, so scripts from any "
                    "origin are allowed.",
                    evidence=value,
                    remediation="Add a 'default-src' or 'script-src' directive.",
                    reference=ref,
                )
            )
            return out
        lowered = [s.lower() for s in script]
        has_nonce_or_hash = any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in lowered
        )
        if (
            "'unsafe-inline'" in lowered
            and not has_nonce_or_hash
            and "'strict-dynamic'" not in lowered
        ):
            out.append(
                self.finding(
                    "HDR-CSP-UNSAFE-INLINE",
                    "CSP allows 'unsafe-inline' scripts",
                    Severity.MEDIUM,
                    "'unsafe-inline' lets injected inline <script> blocks and event handlers "
                    "run, which defeats most of the XSS protection CSP provides.",
                    evidence=value,
                    remediation="Remove 'unsafe-inline' and use nonces or hashes for the "
                    "inline scripts you need.",
                    reference=ref + "/script-src#unsafe_inline_script",
                )
            )
        if "'unsafe-eval'" in lowered:
            out.append(
                self.finding(
                    "HDR-CSP-UNSAFE-EVAL",
                    "CSP allows 'unsafe-eval'",
                    Severity.MEDIUM,
                    "'unsafe-eval' allows eval() and similar string-to-code APIs, widening "
                    "the impact of XSS.",
                    evidence=value,
                    remediation="Refactor code that relies on eval/new Function and drop "
                    "'unsafe-eval'.",
                    reference=ref + "/script-src#unsafe_eval_expressions",
                )
            )
        wild = [s for s in script if _is_wildcard_source(s)]
        if wild:
            out.append(
                self.finding(
                    "HDR-CSP-WILDCARD",
                    "CSP script sources include a wildcard",
                    Severity.MEDIUM,
                    f"Script sources {', '.join(wild)} allow scripts from (almost) any origin.",
                    evidence=value,
                    remediation="Replace wildcards with an explicit list of trusted origins.",
                    reference=ref,
                )
            )
        if "object-src" not in policy and "'none'" not in [
            s.lower() for s in policy.get("default-src", [])
        ]:
            out.append(
                self.finding(
                    "HDR-CSP-NO-OBJECT-SRC",
                    "CSP does not restrict plugins (object-src)",
                    Severity.INFO,
                    "Without \"object-src 'none'\", legacy plugin content may be used to "
                    "bypass the policy.",
                    evidence=value,
                    remediation="Add \"object-src 'none'\".",
                    reference=ref + "/object-src",
                )
            )
        return out

    # ------------------------------------------------------------------ framing
    def _framing(self, h: httpx.Headers, csp: dict[str, list[str]]) -> list[Finding]:
        xfo = h.get("x-frame-options")
        if "frame-ancestors" in csp:
            return []
        if not xfo:
            return [
                self.finding(
                    "HDR-CLICKJACKING",
                    "No clickjacking protection",
                    Severity.MEDIUM,
                    "Neither X-Frame-Options nor CSP 'frame-ancestors' is set, so the page "
                    "can be embedded in a frame on any site (clickjacking).",
                    remediation="Send \"Content-Security-Policy: frame-ancestors 'self'\" "
                    "(and 'X-Frame-Options: SAMEORIGIN' for old browsers).",
                    reference=MDN + "X-Frame-Options",
                )
            ]
        if xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            return [
                self.finding(
                    "HDR-XFO-INVALID",
                    "X-Frame-Options has an invalid value",
                    Severity.LOW,
                    "Only DENY and SAMEORIGIN are supported by modern browsers; other values "
                    "(such as ALLOW-FROM) are ignored.",
                    evidence=f"X-Frame-Options: {xfo}",
                    remediation="Use 'DENY' or 'SAMEORIGIN', or CSP 'frame-ancestors'.",
                    reference=MDN + "X-Frame-Options",
                )
            ]
        return []

    # ------------------------------------------------------------------ the rest
    def _simple(self, h: httpx.Headers) -> list[Finding]:
        out: list[Finding] = []
        xcto = h.get("x-content-type-options")
        if not xcto or xcto.strip().lower() != "nosniff":
            out.append(
                self.finding(
                    "HDR-XCTO-MISSING",
                    "X-Content-Type-Options: nosniff missing",
                    Severity.LOW,
                    "Browsers may MIME-sniff responses and execute content with an "
                    "unexpected type.",
                    evidence=f"X-Content-Type-Options: {xcto}" if xcto else "",
                    remediation="Send 'X-Content-Type-Options: nosniff'.",
                    reference=MDN + "X-Content-Type-Options",
                )
            )

        rp = h.get("referrer-policy")
        if not rp:
            out.append(
                self.finding(
                    "HDR-REFERRER-MISSING",
                    "Referrer-Policy header missing",
                    Severity.LOW,
                    "Without an explicit policy, full URLs (which may contain tokens or "
                    "personal data) can leak to third parties in the Referer header.",
                    remediation="Send 'Referrer-Policy: strict-origin-when-cross-origin' "
                    "(or 'no-referrer').",
                    reference=MDN + "Referrer-Policy",
                )
            )
        else:
            last = [p.strip().lower() for p in rp.split(",") if p.strip()][-1:]
            if last and last[0] in ("unsafe-url", "no-referrer-when-downgrade"):
                out.append(
                    self.finding(
                        "HDR-REFERRER-UNSAFE",
                        "Referrer-Policy leaks full URLs",
                        Severity.LOW
                        if last[0] == "no-referrer-when-downgrade"
                        else Severity.MEDIUM,
                        f"'{last[0]}' sends the full URL, including path and query, to other "
                        "origins.",
                        evidence=f"Referrer-Policy: {rp}",
                        remediation="Use 'strict-origin-when-cross-origin' or 'no-referrer'.",
                        reference=MDN + "Referrer-Policy",
                    )
                )

        if "permissions-policy" not in h:
            out.append(
                self.finding(
                    "HDR-PERMISSIONS-MISSING",
                    "Permissions-Policy header missing",
                    Severity.LOW,
                    "The page does not restrict powerful browser features (camera, "
                    "microphone, geolocation...) for itself and embedded frames.",
                    remediation="Send e.g. 'Permissions-Policy: camera=(), microphone=(), "
                    "geolocation=()' disabling what you do not use.",
                    reference=MDN + "Permissions-Policy",
                )
            )

        coop = h.get("cross-origin-opener-policy")
        if not coop:
            out.append(
                self.finding(
                    "HDR-COOP-MISSING",
                    "Cross-Origin-Opener-Policy header missing",
                    Severity.LOW,
                    "Without COOP, cross-origin windows opened by or opening this page share "
                    "a browsing context group, enabling XS-Leaks and tabnabbing.",
                    remediation="Send 'Cross-Origin-Opener-Policy: same-origin' (or "
                    "'same-origin-allow-popups').",
                    reference=MDN + "Cross-Origin-Opener-Policy",
                )
            )
        elif coop.strip().lower() == "unsafe-none":
            out.append(
                self.finding(
                    "HDR-COOP-UNSAFE",
                    "Cross-Origin-Opener-Policy is 'unsafe-none'",
                    Severity.INFO,
                    "'unsafe-none' explicitly disables COOP isolation.",
                    evidence=f"Cross-Origin-Opener-Policy: {coop}",
                    remediation="Use 'same-origin' where possible.",
                    reference=MDN + "Cross-Origin-Opener-Policy",
                )
            )

        if "cross-origin-resource-policy" not in h:
            out.append(
                self.finding(
                    "HDR-CORP-MISSING",
                    "Cross-Origin-Resource-Policy header missing",
                    Severity.INFO,
                    "CORP lets you stop other origins from embedding your resources, "
                    "mitigating Spectre-style side-channel leaks.",
                    remediation="Send 'Cross-Origin-Resource-Policy: same-origin' (or "
                    "'same-site').",
                    reference=MDN + "Cross-Origin-Resource-Policy",
                )
            )
        return out


__all__ = ["OWASP_HEADERS", "SecurityHeadersCheck", "parse_csp"]
