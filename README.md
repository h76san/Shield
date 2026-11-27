<div align="center">

# 🛡️ WebShield

**A passive, non-intrusive website security scanner for your terminal and your CI pipeline.**

[![CI](https://github.com/OWNER/webshield/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/webshield/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Checked with mypy](https://img.shields.io/badge/mypy-strict-2a6db2)](https://mypy-lang.org/)
[![Coverage](https://img.shields.io/badge/coverage-%3E95%25-brightgreen)](#development)

</div>

WebShield looks at a website the way a browser does — a handful of ordinary HTTP
requests, one TLS handshake and a few DNS lookups — and tells you what is
misconfigured, how bad it is, and exactly how to fix it. Every target gets a
**score from 0 to 100** and a **grade from A+ to F**.

No exploitation. No brute forcing. No fuzzing. Just the stuff you should already
have right.

<p align="center">
  <!-- Regenerate with: python scripts/make_examples.py (or replace with a PNG/GIF demo) -->
  <img src="docs/screenshot.svg" alt="WebShield terminal output" width="820">
</p>

> **⚠️ Only scan websites you own or have explicit permission to test.**
> See [Legal & ethical use](#legal--ethical-use).

---

## Contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Sample output](#sample-output)
- [Checks](#checks)
- [How scoring works](#how-scoring-works)
- [Using WebShield in CI/CD](#using-webshield-in-cicd)
- [Adding a new check](#adding-a-new-check)
- [Development](#development)
- [Roadmap](#roadmap)
- [Legal & ethical use](#legal--ethical-use)

## Features

- **9 passive checks**: security headers, information disclosure, SSL/TLS,
  cookies, CORS, HTTP methods, `security.txt`/`robots.txt`, mixed content, and
  DNS email security (SPF, DMARC, CAA).
- **Actionable findings**: every finding has a severity, evidence, a fix and a
  link to OWASP / MDN / the relevant RFC.
- **Score & grade** using a documented, predictable model.
- **Four output formats**: colored terminal table, JSON, Markdown, and a
  standalone dark-theme HTML report.
- **CI-friendly**: `--fail-on high` makes the process exit non-zero, and there is a
  ready-made GitHub Action.
- **Polite by design**: about 6 HTTP requests per target, a hard request
  budget, a delay between requests, timeouts and connection-level retries.
- **Fast**: checks run concurrently with `asyncio` and share cached responses.
- **Extensible**: drop a `BaseCheck` subclass into `webshield/checks/` (or ship one
  in a plugin package) and it is registered automatically.

## Installation

Requires **Python 3.10+**.

```bash
# from PyPI (once published)
pipx install webshield          # or: pip install webshield

# from source
git clone https://github.com/OWNER/webshield.git
cd webshield
pip install .
```

### Docker

```bash
docker build -t webshield .
docker run --rm webshield scan https://example.com
# write a report to the current directory
docker run --rm -v "$PWD:/out" webshield scan https://example.com -o /out/report.html
```

## Usage

```bash
webshield scan https://example.com                              # pretty terminal report
webshield scan example.com --verbose                            # include info findings & details
webshield scan https://example.com --output report.html --format html
webshield scan https://example.com --format json -o report.json
webshield scan https://example.com --format markdown > report.md
webshield scan -f targets.txt                                   # many targets, one per line
webshield scan https://example.com --only headers,ssl --timeout 10
webshield scan https://example.com --fail-on high               # exit 1 on high/critical
webshield list-checks
```

| Option | Default | Description |
|---|---|---|
| `TARGETS...` | | One or more URLs. `https://` is assumed when no scheme is given. |
| `-f, --file` | | File with one target per line; `#` starts a comment. |
| `--format` | from `-o` extension, else `terminal` | `terminal`, `json`, `markdown`, `html`. |
| `-o, --output` | stdout | Write the report to a file (`.json`, `.md`, `.html` pick the format). |
| `--only` | all | Comma-separated check names (see `webshield list-checks`). |
| `--timeout` | `10` | Per-request timeout in seconds. |
| `--delay` | `0.25` | Minimum seconds between two requests to the same target. |
| `--fail-on` | `none` | `critical`, `high`, `medium`, `low`, `info` or `none`. |
| `-v, --verbose` | off | Show informational findings and full descriptions. |

**Exit codes:** `0` OK · `1` a finding at or above `--fail-on` exists · `2` usage
error or every target was unreachable.

## Sample output

```text
┌─ WebShield · https://example.com/ ──────────────────────────────────────────┐
│   D    48/100   0 critical  0 high  5 medium  6 low  4 info                 │
│ https://example.com/ · 2.4s · 6 requests                                    │
└─────────────────────────────────────────────────────────────────────────────┘
  Severity    Finding                                 Remediation
 ─────────────────────────────────────────────────────────────────────────────
  MEDIUM      No clickjacking protection              Send "Content-Security-
              HDR-CLICKJACKING                        Policy: frame-ancestors
                                                      'self'" ...
  MEDIUM      Content-Security-Policy header missing  Start with "Content-...
  MEDIUM      Strict-Transport-Security header ...    Send 'Strict-Transport-...
  MEDIUM      Deprecated protocol supported: TLSv1.0  Disable TLS 1.0/1.1 ...
  MEDIUM      HTTP does not redirect to HTTPS         Answer every HTTP request...
  LOW         No CAA record                           Publish e.g. ...
  ...
  4 informational finding(s) hidden; use --verbose to show them.
```

Full example reports are in [`examples/`](examples/): [JSON](examples/report.json),
[HTML](examples/report.html) and [Markdown](examples/report.md).

## Checks

| Name | What it looks at |
|---|---|
| `headers` | `Strict-Transport-Security` (max-age, includeSubDomains, preload), `Content-Security-Policy` (`unsafe-inline`, `unsafe-eval`, wildcards, missing `object-src`), `X-Frame-Options` / CSP `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` |
| `disclosure` | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, … revealing technology or versions |
| `ssl` | Certificate validity, days to expiry, issuer, hostname match, self-signed / untrusted chain, TLS 1.0/1.1 support, HTTP → HTTPS redirect |
| `cookies` | `Secure`, `HttpOnly` and `SameSite` on every `Set-Cookie` (values are redacted in reports) |
| `cors` | `Access-Control-Allow-Origin: *` (especially with credentials), `null` origin, reflected arbitrary origin |
| `methods` | One `OPTIONS` request; flags advertised `TRACE`, `TRACK`, `PUT`, `DELETE`, `CONNECT` |
| `wellknown` | `/.well-known/security.txt` presence and RFC 9116 validity; `robots.txt` disallowed paths (informational) |
| `mixed_content` | `http://` scripts, styles, frames, images, media and form targets on an HTTPS page |
| `dns` | SPF (`+all`, `?all`, missing `all`, multiple records), DMARC policy and `rua`, CAA |

### Requests per target

| Request | Used by |
|---|---|
| `GET /` (following up to 5 redirects) | headers, disclosure, cookies, cors, mixed_content |
| `GET /` with a dummy `Origin` header | cors (reflection test) |
| `GET http://host/` (no redirect follow) | ssl (redirect test) |
| `OPTIONS /` | methods |
| `GET /.well-known/security.txt` | wellknown |
| `GET /robots.txt` | wellknown |

Plus up to three TLS handshakes (normal, TLS 1.0, TLS 1.1) and a few DNS lookups.
A hard budget of 12 requests per target applies no matter what, and the CLI waits
0.25 s between requests by default.

## How scoring works

The full model is in [`src/webshield/scoring.py`](src/webshield/scoring.py). In short:

1. Every target starts at **100**.
2. Each finding subtracts points by severity:

   | Severity | Points |
   |---|---|
   | critical | 40 |
   | high | 20 |
   | medium | 8 |
   | low | 3 |
   | info | 0 |

3. Non-critical deductions are **capped at 30 points per check**, so one noisy
   area (say, ten cookies missing `HttpOnly`) cannot sink the score alone.
4. Any **critical** finding caps the score at **39** (always an F).
5. The score maps to a grade:

   | Grade | Score |
   |---|---|
   | A+ | ≥ 95 *and* no finding above `low` |
   | A | ≥ 85 |
   | B | ≥ 70 |
   | C | ≥ 55 |
   | D | ≥ 40 |
   | F | < 40 |

If the target cannot be fetched at all, no score is given (`N/A`).

## Using WebShield in CI/CD

### GitHub Action

```yaml
# .github/workflows/webshield.yml
name: WebShield
on:
  schedule: [{ cron: "0 6 * * 1" }]   # every Monday
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: OWNER/webshield@v0.1.0
        with:
          targets: https://staging.example.com
          fail-on: high
          report: webshield-report.html
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: webshield-report
          path: webshield-report.html
```

The action also writes a Markdown summary to the job summary page.

### Any other CI

```bash
pip install webshield
webshield scan "$TARGET_URL" --fail-on high --format json -o webshield.json
```

## Adding a new check

1. Create `src/webshield/checks/my_check.py`:

   ```python
   from webshield.checks.base import BaseCheck
   from webshield.context import ScanContext
   from webshield.models import Finding, Severity


   class XSSProtectionCheck(BaseCheck):
       name = "xss-protection"          # used with --only
       title = "X-XSS-Protection"
       description = "Flags the obsolete X-XSS-Protection header when enabled."

       async def run(self, ctx: ScanContext) -> list[Finding]:
           page = await ctx.get_page()  # cached, shared with other checks
           value = page.headers.get("x-xss-protection", "")
           if value.startswith("1"):
               return [
                   self.finding(
                       "XSS-PROTECTION-ENABLED",
                       "Obsolete X-XSS-Protection filter enabled",
                       Severity.LOW,
                       "The legacy XSS auditor can introduce cross-site leaks.",
                       evidence=f"X-XSS-Protection: {value}",
                       remediation="Send 'X-XSS-Protection: 0' and rely on CSP instead.",
                       reference="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection",
                   )
               ]
           return []
   ```

2. That's it: subclasses of `BaseCheck` are registered automatically, so
   `webshield list-checks` will show it.
3. Add tests in `tests/checks/test_my_check.py` using the `respx_mock` and
   `make_ctx` fixtures (look at the existing tests). **Tests must never touch the
   real network.**

Use `ctx.get_page()`, `ctx.fetch(path)` or `ctx.request(method, url)` for HTTP (all
cached, rate-limited and budgeted), `ctx.get_tls()` for TLS details and
`ctx.dns(name, rdtype)` for DNS. Keep checks passive: no payloads, no guessing
paths, no state-changing requests.

**Third-party plugins** can register checks without touching this repo by
exposing an entry point:

```toml
[project.entry-points."webshield.checks"]
my_checks = "my_package.checks"
```

## Development

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

ruff check src tests          # lint
ruff format src tests         # format
mypy                          # strict type checking
pytest --cov                  # tests + coverage (fails under 80 %)
```

The tests use [respx](https://lundberg.github.io/respx/) for HTTP and in-memory
fakes for TLS and DNS, so they run offline in a couple of seconds. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [ ] Publish to PyPI and GHCR
- [ ] SARIF output for GitHub code scanning
- [ ] Baseline file to suppress accepted findings
- [ ] Subresource Integrity (SRI) check for third-party scripts
- [ ] Weak cipher suite and certificate key size reporting
- [ ] DNSSEC and MTA-STS / TLS-RPT checks
- [ ] Compare two scans (regression mode)
- [ ] Config file (`webshield.toml`) for per-project defaults

## Legal & ethical use

WebShield is meant for **site owners, developers and authorised security
testers**. It sends only normal requests that any browser could send, but
scanning systems without permission may still break the law or a service's
terms where you live.

- Only scan websites you **own** or have **explicit written permission** to test.
- Keep the defaults (rate limiting, request budget) when scanning production.
- Findings are hints from passive checks. They do not prove that a site is
  vulnerable, and a clean report does not prove that it is secure.

The software is provided "as is" without warranty of any kind (see [LICENSE](LICENSE)).
The authors are not responsible for misuse or for any damage caused by this tool.
A short version of this notice is shown on the first run.

To report a vulnerability in WebShield itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
