# WebLens scan report

- **Target:** http://127.0.0.1:8767
- **HTTP status:** 200
- **Scanned at:** 2026-12-27T17:56:08Z
- **Risk score:** 0/100 (grade **F**)
- **Findings:** 2 critical, 2 high, 5 medium, 4 low, 2 info

## Summary

| Severity | Count |
| --- | ---: |
| critical | 2 |
| high | 2 |
| medium | 5 |
| low | 4 |
| info | 2 |

## Findings

### 1. [CRITICAL] Exposed environment file

- **ID:** exposed-env-file
- **URL:** http://127.0.0.1:8767/.env
- **Evidence:** HTTP 200 for /.env (124 bytes)
- **Details:** The .env file is publicly readable. It usually contains database passwords, API keys and application secrets.
- **Remediation:** Block dotfiles at the web server, rotate every secret in the file and never ship .env to production web roots.

### 2. [CRITICAL] Exposed Git configuration

- **ID:** exposed-git-config
- **URL:** http://127.0.0.1:8767/.git/config
- **Evidence:** HTTP 200 for /.git/config (165 bytes)
- **Details:** The web server returns the repository's .git/config file. It discloses remote URLs and may contain credentials or tokens.
- **Remediation:** Deny requests to /.git/ at the web server and never deploy the repository into the web root.

### 3. [HIGH] Arbitrary origin reflected with credentials

- **ID:** cors-reflected-with-credentials
- **URL:** http://127.0.0.1:8767
- **Evidence:** Access-Control-Allow-Origin: https://evil.example; Access-Control-Allow-Credentials: true
- **Details:** The server reflected an attacker-controlled Origin and allows credentials. Any website can read authenticated responses from this endpoint.
- **Remediation:** Allow only an explicit list of trusted origins, never reflect Origin, and disable credentials unless required.

### 4. [HIGH] Missing Content-Security-Policy header

- **ID:** missing-csp
- **URL:** http://127.0.0.1:8767
- **Evidence:** No Content-Security-Policy header in the HTML response.
- **Details:** The page has no Content-Security-Policy, so the browser applies no restriction on which scripts run or which sites may frame the page.
- **Remediation:** Add a Content-Security-Policy such as default-src 'self'; frame-ancestors 'none'; object-src 'none'.

### 5. [MEDIUM] Cookie 'sessionid' is missing security attributes

- **ID:** cookie-missing-flags
- **URL:** http://127.0.0.1:8767
- **Evidence:** Set-Cookie: sessionid=... is missing HttpOnly, SameSite
- **Details:** Cookie 'sessionid' is set without: HttpOnly, SameSite. Cookies without these attributes are easier to steal through XSS or a network attacker.
- **Remediation:** Set cookies with HttpOnly, Secure and SameSite=Lax (or Strict).

### 6. [MEDIUM] Directory listing is enabled

- **ID:** directory-listing-enabled
- **URL:** http://127.0.0.1:8767/files/
- **Evidence:** HTTP 200 for /files/ contains an 'Index of /' listing
- **Details:** The server returns an auto-generated index that may expose files not meant to be public.
- **Remediation:** Disable auto-indexing (Options -Indexes in Apache, autoindex off in nginx).

### 7. [MEDIUM] Target is served over plain HTTP

- **ID:** insecure-http
- **URL:** http://127.0.0.1:8767
- **Evidence:** http://127.0.0.1:8767 answered over http://
- **Details:** The site responds over unencrypted HTTP. Traffic can be read and modified in transit.
- **Remediation:** Serve the site over HTTPS only and redirect HTTP requests to HTTPS.

### 8. [MEDIUM] Missing clickjacking protection

- **ID:** missing-clickjacking-protection
- **URL:** http://127.0.0.1:8767
- **Evidence:** No X-Frame-Options header and no frame-ancestors directive.
- **Details:** Neither X-Frame-Options nor CSP frame-ancestors is set, so any site can embed the page in a frame.
- **Remediation:** Set X-Frame-Options: DENY or add frame-ancestors 'none' to the Content-Security-Policy.

### 9. [MEDIUM] HTTP TRACE method is enabled

- **ID:** trace-method-enabled
- **URL:** http://127.0.0.1:8767
- **Evidence:** Allow: GET, OPTIONS, POST, PUT, TRACE
- **Details:** TRACE echoes request headers back to the client and enables Cross-Site Tracing (XST).
- **Remediation:** Disable TRACE on the web server (for Apache: TraceEnable off).

### 10. [LOW] Missing X-Content-Type-Options: nosniff

- **ID:** missing-nosniff
- **URL:** http://127.0.0.1:8767
- **Evidence:** X-Content-Type-Options header is missing or not 'nosniff'.
- **Details:** Without nosniff, browsers may guess content types and execute files served with the wrong type.
- **Remediation:** Add X-Content-Type-Options: nosniff to every response.

### 11. [LOW] Missing Permissions-Policy header

- **ID:** missing-permissions-policy
- **URL:** http://127.0.0.1:8767
- **Evidence:** No Permissions-Policy header in the response.
- **Details:** No Permissions-Policy is set, so powerful browser features stay available to embedded content.
- **Remediation:** Set Permissions-Policy explicitly, for example: geolocation=(), camera=(), microphone=().

### 12. [LOW] Missing Referrer-Policy header

- **ID:** missing-referrer-policy
- **URL:** http://127.0.0.1:8767
- **Evidence:** No Referrer-Policy header in the response.
- **Details:** Without a Referrer-Policy, full URLs (including query strings and tokens) can leak to other origins.
- **Remediation:** Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.

### 13. [LOW] Potentially risky HTTP methods are advertised

- **ID:** risky-methods-advertised
- **URL:** http://127.0.0.1:8767
- **Evidence:** Allow: GET, OPTIONS, POST, PUT, TRACE
- **Details:** The server advertises write methods (PUT). If they are not strictly required, they widen the attack surface.
- **Remediation:** Disable HTTP methods the application does not need.

### 14. [INFO] robots.txt is present

- **ID:** robots-txt-present
- **URL:** http://127.0.0.1:8767/robots.txt
- **Evidence:** robots.txt present; Disallow: /admin/; Disallow: /backup/
- **Details:** robots.txt is readable and can reveal paths the site would rather keep out of search engines.
- **Remediation:** Do not rely on robots.txt to hide sensitive paths; require authentication instead.

### 15. [INFO] Server header discloses software version

- **ID:** server-version-disclosure
- **URL:** http://127.0.0.1:8767
- **Evidence:** Server: DemoServer/1.2.3 Python/3.14.8
- **Details:** The Server header reveals the server software and version, which helps attackers match known exploits.
- **Remediation:** Remove version information from the Server header.
