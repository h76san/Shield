"""Cross-Origin Resource Sharing configuration."""

from __future__ import annotations

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

REFERENCE = "https://portswigger.net/web-security/cors"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"

#: A harmless origin we own nothing about; used to detect origin reflection.
PROBE_ORIGIN = "https://webshield-cors-probe.invalid"


class CORSCheck(BaseCheck):
    name = "cors"
    title = "CORS"
    description = (
        "Access-Control-Allow-Origin wildcards, null and reflected origins with credentials."
    )

    async def run(self, ctx: ScanContext) -> list[Finding]:
        page = await ctx.get_page()
        out: list[Finding] = []

        acao = page.headers.get("access-control-allow-origin", "").strip()
        creds = page.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        if acao == "*":
            out.append(
                self.finding(
                    "CORS-WILDCARD-CREDENTIALS" if creds else "CORS-WILDCARD",
                    "CORS allows any origin" + (" with credentials" if creds else ""),
                    Severity.HIGH if creds else Severity.LOW,
                    (
                        "'Access-Control-Allow-Origin: *' combined with "
                        "'Access-Control-Allow-Credentials: true' is an invalid and dangerous "
                        "configuration that suggests credentialed responses are meant to be "
                        "shared with any site."
                    )
                    if creds
                    else (
                        "Any website can read this response from a visitor's browser. That is "
                        "fine for public data but not for anything user-specific."
                    ),
                    evidence=f"Access-Control-Allow-Origin: {acao}"
                    + ("\nAccess-Control-Allow-Credentials: true" if creds else ""),
                    remediation="Return an explicit allow-list of trusted origins instead of '*'.",
                    reference=MDN,
                )
            )
        elif acao.lower() == "null":
            out.append(self._null(creds))

        # One extra request with a foreign Origin header to detect reflection.
        probe = await ctx.request("GET", str(page.url), headers={"Origin": PROBE_ORIGIN})
        p_acao = probe.headers.get("access-control-allow-origin", "").strip()
        p_creds = (
            probe.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        )
        if p_acao == PROBE_ORIGIN:
            out.append(
                self.finding(
                    "CORS-REFLECTED-ORIGIN",
                    "CORS reflects arbitrary origins" + (" with credentials" if p_creds else ""),
                    Severity.HIGH if p_creds else Severity.MEDIUM,
                    "The server copies any Origin header into Access-Control-Allow-Origin, "
                    "so every website can read responses"
                    + (" including the visitor's authenticated data." if p_creds else "."),
                    evidence=f"Origin: {PROBE_ORIGIN} -> Access-Control-Allow-Origin: {p_acao}"
                    + ("; Access-Control-Allow-Credentials: true" if p_creds else ""),
                    remediation="Validate the Origin against a strict allow-list before "
                    "echoing it.",
                    reference=REFERENCE,
                )
            )
        elif p_acao.lower() == "null" and acao.lower() != "null":
            out.append(self._null(p_creds))
        return out

    def _null(self, creds: bool) -> Finding:
        return self.finding(
            "CORS-NULL-ORIGIN",
            "CORS trusts the 'null' origin",
            Severity.HIGH if creds else Severity.MEDIUM,
            "Sandboxed iframes and local files send 'Origin: null', so an attacker can "
            "easily obtain a trusted 'null' origin.",
            evidence="Access-Control-Allow-Origin: null"
            + ("; Access-Control-Allow-Credentials: true" if creds else ""),
            remediation="Never allow the 'null' origin.",
            reference=REFERENCE,
        )
