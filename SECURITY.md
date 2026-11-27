# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability in WebShield

Please **do not open a public issue** for security problems in WebShield itself.

Report privately through GitHub's
[private vulnerability reporting](https://github.com/OWNER/webshield/security/advisories/new)
("Security" tab → "Report a vulnerability").

Please include:

- the affected version (`webshield --version`)
- steps to reproduce or a proof of concept
- the impact you expect

We aim to acknowledge reports within 3 working days and to ship a fix or
mitigation within 30 days for confirmed issues. We are happy to credit you in
the release notes.

## Scope

In scope: vulnerabilities in WebShield's code, for example a crafted response
that causes code execution, writes outside the chosen output path, or injects
script into the HTML report.

Out of scope: findings that WebShield reports about third-party websites.
Report those to the site owner, ideally through their `security.txt`.
