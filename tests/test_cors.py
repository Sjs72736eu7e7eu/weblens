import unittest

from weblens.checks import cors
from weblens.checks.base import ScanContext
from weblens.fetch import fetch
from weblens.model import Severity
from tests.helpers import TestServer, make_handler


def run_cors(headers):
    route = "/" if headers is None else "/"
    handler = make_handler({"/": (200, headers or [], "<html></html>")})
    with TestServer(handler) as server:
        response = fetch(server.url)
        ctx = ScanContext(target=server.url, response=response)
        return cors.check(ctx)


class CorsCheckTests(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_high(self):
        findings = run_cors(
            [
                ("Access-Control-Allow-Origin", "https://evil.example"),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, "cors-reflected-with-credentials")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_reflected_origin_without_credentials_is_medium(self):
        findings = run_cors([("Access-Control-Allow-Origin", "https://evil.example")])
        self.assertEqual(findings[0].id, "cors-arbitrary-origin")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_wildcard_origin_is_low(self):
        findings = run_cors([("Access-Control-Allow-Origin", "*")])
        self.assertEqual(findings[0].id, "cors-wildcard-origin")
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_wildcard_origin_with_credentials_is_medium(self):
        findings = run_cors(
            [
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        )
        self.assertEqual(findings[0].id, "cors-wildcard-origin")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_null_origin_is_high(self):
        findings = run_cors([("Access-Control-Allow-Origin", "null")])
        self.assertEqual(findings[0].id, "cors-null-origin-allowed")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_matching_explicit_origin_is_clean(self):
        self.assertEqual(run_cors([("Access-Control-Allow-Origin", "https://trusted.example")]), [])
