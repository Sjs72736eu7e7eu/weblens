# WebLens

[![CI](https://github.com/Sjs72736eu7e7eu/weblens/actions/workflows/ci.yml/badge.svg)](https://github.com/Sjs72736eu7e7eu/weblens/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

A fast, **zero-dependency** web security auditor that tells you what an attacker
would notice first: leaked `.git` / `.env` files, missing security headers,
unprotected cookies, permissive CORS, risky HTTP methods and broken TLS setup.

Every check is a plain `GET`, `HEAD` or `OPTIONS` request. No brute forcing, no
payloads, no exploitation — WebLens is a defensive reconnaissance tool you can
point at your own sites without fear.

## Why WebLens

- **Zero dependencies.** One Python 3.10+ interpreter is all it needs.
- **Safe by design.** Detection only; read-only requests with a custom User-Agent.
- **Actionable output.** Every finding comes with evidence, a description and a concrete fix.
- **Report ready.** Colour terminal output, JSON for automation and Markdown for humans.
- **CI friendly.** `--fail-on` turns findings into an exit code.
- **Tested.** 58 unit and integration tests cover every check and both a vulnerable and a hardened target.

## Install

```bash
git clone https://github.com/Sjs72736eu7e7eu/weblens.git
cd weblens

# run it straight from the checkout
python -m weblens --help

# or install the `weblens` command
pip install .
```

## Quick start

```bash
python -m weblens scan https://example.com
```

Write reports:

```bash
python -m weblens scan https://example.com \
  --md report.md \
  --json report.json
```

Use it in CI (exit code 2 when any finding is high or worse):

```bash
python -m weblens scan https://staging.example.com --quiet --fail-on high
```

Pick individual checks:

```bash
python -m weblens scan https://example.com --checks headers,cookies,tls
```

List checks:

```bash
python -m weblens checks
```

### Try it locally

`examples/vuln_demo.py` is a deliberately insecure server for testing:

```bash
python examples/vuln_demo.py --port 8080
# in a second terminal
python -m weblens scan http://127.0.0.1:8080 --md report.md
```

See `examples/sample-report.md` for the generated report.

## Sample output

```
WebLens 0.1.0 — scan report
Target   : http://127.0.0.1:8080 (HTTP 200, 72 ms)
Scanned  : 2026-12-27T17:56:08Z
Score    : 0/100 (grade F)
Findings : 2 critical, 2 high, 5 medium, 4 low, 2 info

CRITICAL exposed-env-file — Exposed environment file
         url      : http://127.0.0.1:8080/.env
         evidence : HTTP 200 for /.env (124 bytes)
         detail   : The .env file is publicly readable. It usually contains database passwords, API keys and application secrets.
         fix      : Block dotfiles at the web server, rotate every secret in the file and never ship .env to production web roots.

HIGH     cors-reflected-with-credentials — Arbitrary origin reflected with credentials
         ...
```

## Checks

| Check | What it looks for |
| --- | --- |
| `headers` | Missing or weak HSTS, CSP, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; version disclosure via `Server` and `X-Powered-By`; plain HTTP targets. |
| `cookies` | Cookies set without `HttpOnly`, `Secure` or `SameSite`, with higher severity for session cookies. |
| `cors` | Arbitrary origin reflection, reflection with credentials, `null` origin and wildcard `Access-Control-Allow-Origin`. |
| `methods` | `TRACE` and write methods advertised in `Allow` on `OPTIONS`. |
| `files` | Exposed `/.git/config`, `/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/.DS_Store`, backup archives, SQL dumps, `phpinfo.php`, `/server-status`, Spring Boot `/actuator/env`, `docker-compose.yml`, `/.aws/credentials`, `/openapi.json`, directory listing and `robots.txt`. Soft-404 pages are filtered out and each probe validates content, so normal 404 pages do not produce false positives. |
| `tls` | Self-signed, expired, expiring-soon, hostname-mismatch and untrusted certificates; obsolete TLS protocol versions. |

### Scoring

Findings are weighted by severity — critical 25, high 12, medium 6, low 2, info 0 —
and the score starts at 100 (minimum 0). Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60,
E ≥ 50, F below.

## CLI reference

```
weblens scan <url>
    --checks <names>        comma-separated checks (default: all)
    --timeout <seconds>     per-request timeout (default: 10)
    --workers <n>           concurrent file probes (default: 8)
    --json <path>           write JSON report
    --md <path>             write Markdown report
    --fail-on <severity>    exit 2 when any finding is at least this severe
    --no-color              disable ANSI colors
    --quiet                 one-line summary only

weblens checks              list available checks
weblens --version
```

Exit codes: `0` success, `1` invalid arguments or unreachable target, `2` findings
at or above the `--fail-on` threshold.

## Development

```bash
python -m unittest discover -v
```

The suite spins up local HTTP and HTTPS servers, so it needs no internet access.
The TLS tests require `openssl` on the PATH and are skipped otherwise.

Project layout:

```
weblens/
  cli.py          command line entry point
  scanner.py      orchestrates checks and builds ScanResult
  fetch.py        small hardened HTTP client on urllib
  model.py        Finding, Severity, scoring and grading
  report.py       terminal, Markdown and JSON renderers
  checks/         headers, cookies, cors, methods, files, tls
examples/
  vuln_demo.py    deliberately insecure demo server
  sample-report.md
tests/            unit and end-to-end tests
```

## Responsible use

WebLens only ever sends read-only requests (`GET`, `HEAD`, `OPTIONS`) and looks for
commonly exposed files. Use it on systems you own or have explicit permission to test.
Scanning third-party hosts without authorisation may be illegal in your jurisdiction.

## License

[MIT](LICENSE)
