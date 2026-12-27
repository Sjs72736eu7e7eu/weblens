import unittest

from weblens.checks import headers
from weblens.checks.base import ScanContext
from weblens.fetch import FetchResult

HARDENED = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
]


def make_context(pairs=(), url="https://example.com/", content_type="text/html"):
    headers_map = {"content-type": [content_type]}
    for key, value in pairs:
        headers_map.setdefault(key.lower(), []).append(value)
    response = FetchResult(ok=True, url=url, status=200, headers=headers_map, body=b"<html></html>")
    return ScanContext(target=url, response=response)


def ids_for(ctx):
    return {finding.id for finding in headers.check(ctx)}


class HeaderCheckTests(unittest.TestCase):
    def test_hardened_headers_produce_no_findings(self):
        self.assertEqual(ids_for(make_context(HARDENED)), set())

    def test_missing_headers_are_all_reported(self):
        found = ids_for(make_context())
        self.assertEqual(
            found,
            {
                "missing-hsts",
                "missing-csp",
                "missing-clickjacking-protection",
                "missing-nosniff",
                "missing-referrer-policy",
                "missing-permissions-policy",
            },
        )

    def test_weak_hsts_max_age(self):
        pairs = [p for p in HARDENED if p[0] != "Strict-Transport-Security"] + [
            ("Strict-Transport-Security", "max-age=300")
        ]
        self.assertEqual(ids_for(make_context(pairs)), {"weak-hsts-maxage"})

    def test_unsafe_inline_csp(self):
        pairs = [p for p in HARDENED if p[0] != "Content-Security-Policy"] + [
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; script-src 'unsafe-inline'")
        ]
        self.assertEqual(ids_for(make_context(pairs)), {"weak-csp-unsafe-inline"})

    def test_disclosure_headers(self):
        pairs = HARDENED + [("Server", "nginx/1.25.1"), ("X-Powered-By", "PHP/8.1.2")]
        self.assertEqual(ids_for(make_context(pairs)), {"server-version-disclosure", "x-powered-by-disclosure"})

    def test_server_header_without_version_is_not_flagged(self):
        pairs = HARDENED + [("Server", "cloudflare")]
        self.assertEqual(ids_for(make_context(pairs)), set())

    def test_http_target_is_flagged(self):
        self.assertEqual(ids_for(make_context(HARDENED, url="http://example.com/")), {"insecure-http"})

    def test_non_html_response_skips_page_checks(self):
        self.assertEqual(ids_for(make_context(HARDENED, content_type="application/json")), set())

    def test_findings_carry_check_name_and_url(self):
        findings = headers.check(make_context())
        for finding in findings:
            self.assertEqual(finding.check, "headers")
            self.assertEqual(finding.url, "https://example.com/")
