"""Mixed content: http:// resources referenced by an HTTPS page."""

from __future__ import annotations

from html.parser import HTMLParser

from webshield.checks.base import BaseCheck
from webshield.context import ScanContext
from webshield.models import Finding, Severity

REFERENCE = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
MAX_EVIDENCE = 15

# (tag, attribute) -> "active" | "passive" | "form"
RESOURCE_ATTRS: dict[tuple[str, str], str] = {
    ("script", "src"): "active",
    ("iframe", "src"): "active",
    ("frame", "src"): "active",
    ("object", "data"): "active",
    ("embed", "src"): "active",
    ("img", "src"): "passive",
    ("audio", "src"): "passive",
    ("video", "src"): "passive",
    ("video", "poster"): "passive",
    ("source", "src"): "passive",
    ("track", "src"): "passive",
    ("form", "action"): "form",
}
ACTIVE_LINK_RELS = {"stylesheet", "preload", "modulepreload", "prefetch", "manifest", "import"}


class ResourceCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.found: list[tuple[str, str, str]] = []  # (kind, tag, url)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag == "link":
            rels = set(a.get("rel", "").lower().split())
            href = a.get("href", "")
            if href.lower().startswith("http://"):
                kind = "active" if rels & ACTIVE_LINK_RELS else "passive"
                if rels & ({"icon", "apple-touch-icon"} | ACTIVE_LINK_RELS):
                    self.found.append((kind, tag, href))
            return
        for (t, attr), kind in RESOURCE_ATTRS.items():
            if t == tag and a.get(attr, "").lower().startswith("http://"):
                self.found.append((kind, tag, a[attr]))
        srcset = a.get("srcset", "")
        if tag in ("img", "source") and srcset:
            for candidate in srcset.split(","):
                url = candidate.strip().split(" ")[0]
                if url.lower().startswith("http://"):
                    self.found.append(("passive", tag, url))


def collect_resources(html: str) -> list[tuple[str, str, str]]:
    parser = ResourceCollector()
    parser.feed(html)
    parser.close()
    return list(dict.fromkeys(parser.found))


class MixedContentCheck(BaseCheck):
    name = "mixed_content"
    title = "Mixed content"
    description = "http:// scripts, styles, frames, images and form targets on an HTTPS page."

    async def run(self, ctx: ScanContext) -> list[Finding]:
        page = await ctx.get_page()
        if not str(page.url).startswith("https://"):
            return []
        if "html" not in page.headers.get("content-type", "text/html").lower():
            return []
        items = collect_resources(page.text)
        out: list[Finding] = []
        specs = {
            "active": (
                "MIXED-ACTIVE",
                "Active mixed content (scripts, styles or frames over HTTP)",
                Severity.HIGH,
                "Scripts, stylesheets or frames loaded over HTTP can be modified by a network "
                "attacker to take over the page. Modern browsers block them, breaking the site.",
            ),
            "passive": (
                "MIXED-PASSIVE",
                "Passive mixed content (images or media over HTTP)",
                Severity.LOW,
                "Images or media loaded over HTTP can be swapped or observed by a network "
                "attacker; browsers show the page as not fully secure.",
            ),
            "form": (
                "MIXED-FORM",
                "Form submits to an HTTP URL",
                Severity.MEDIUM,
                "Form data (possibly including credentials) would be sent unencrypted.",
            ),
        }
        for kind, (fid, title, sev, desc) in specs.items():
            urls = [f"<{tag}> {url}" for k, tag, url in items if k == kind]
            if not urls:
                continue
            extra = len(urls) - MAX_EVIDENCE
            out.append(
                self.finding(
                    fid,
                    f"{title}: {len(urls)} reference(s)",
                    sev,
                    desc,
                    evidence="\n".join(urls[:MAX_EVIDENCE])
                    + (f"\n... and {extra} more" if extra > 0 else ""),
                    remediation="Load every resource over https:// (or protocol-relative / "
                    "same-origin paths) and consider CSP 'upgrade-insecure-requests'.",
                    reference=REFERENCE,
                )
            )
        return out
