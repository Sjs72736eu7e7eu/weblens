import unittest

from tests.helpers import TestServer, make_handler
from weblens.scanner import available_checks, scan

HARDENED_HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
]

VULN_ROUTES = {
    "/": (
        200,
        [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Set-Cookie", "sessionid=demo; Path=/"),
            ("X-Powered-By", "PHP/8.1.2"),
            ("Access-Control-Allow-Origin", "https://evil.example"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
        "<html><body>Login</body></html>",
    ),
    "/.git/config": (200, [("Content-Type", "text/plain")], "[core]\n\tbare = false\n"),
    "/.env": (200, [("Content-Type", "text/plain")], "SECRET_KEY=abc\n"),
    "/files/": (200, [("Content-Type", "text/html")], "<html><title>Index of /files</title></html>"),
    "/robots.txt": (200, [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /admin/\n"),
}

HARDENED_ROUTES = {
    "/": (
        200,
        HARDENED_HEADERS + [("Set-Cookie", "sessionid=abc; HttpOnly; SameSite=Lax; Path=/")],
        "<html><body>ok</body></html>",
    ),
}


class ScannerTests(unittest.TestCase):
    def test_vulnerable_target_scores_poorly(self):
        handler = make_handler(VULN_ROUTES, options_allow="GET, POST, OPTIONS, TRACE", server_banner="DemoServer/1.2.3")
        with TestServer(handler) as server:
            result = scan(server.url, timeout=5, workers=4)
        ids = {finding.id for finding in result.findings}
        expected = {
            "insecure-http",
            "missing-csp",
            "missing-clickjacking-protection",
            "missing-nosniff",
            "missing-referrer-policy",
            "missing-permissions-policy",
            "cookie-missing-flags",
            "cors-reflected-with-credentials",
            "trace-method-enabled",
            "exposed-git-config",
            "exposed-env-file",
            "directory-listing-enabled",
            "robots-txt-present",
            "server-version-disclosure",
            "x-powered-by-disclosure",
        }
        self.assertTrue(expected.issubset(ids), expected - ids)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.grade, "F")
        self.assertEqual(result.status, 200)

    def test_hardened_http_target_only_reports_insecure_http(self):
        handler = make_handler(HARDENED_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            result = scan(server.url, timeout=5, workers=4)
        self.assertEqual([finding.id for finding in result.findings], ["insecure-http"])
        self.assertEqual(result.score, 94)
        self.assertEqual(result.grade, "A")

    def test_checks_can_be_selected(self):
        handler = make_handler(VULN_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            result = scan(server.url, checks=["headers"], timeout=5)
        self.assertTrue(result.findings)
        self.assertEqual({finding.check for finding in result.findings}, {"headers"})

    def test_unknown_check_raises(self):
        with self.assertRaises(ValueError):
            scan("http://127.0.0.1:1", checks=["does-not-exist"])

    def test_unreachable_target_raises(self):
        with self.assertRaises(RuntimeError):
            scan("http://127.0.0.1:1", timeout=1)

    def test_available_checks_lists_all_sections(self):
        self.assertEqual(available_checks(), ["cookies", "cors", "files", "headers", "methods", "tls"])

    def test_result_serializes(self):
        handler = make_handler(HARDENED_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            result = scan(server.url, timeout=5, workers=4)
        data = result.to_dict()
        self.assertEqual(data["tool"], "weblens")
        self.assertEqual(data["grade"], "A")
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["severity"], "medium")
