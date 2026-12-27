import unittest

from weblens.checks import cookies
from weblens.checks.base import ScanContext
from weblens.fetch import FetchResult
from weblens.model import Severity


def make_context(cookie_values, url="https://example.com/"):
    headers_map = {"content-type": ["text/html"], "set-cookie": list(cookie_values)}
    response = FetchResult(ok=True, url=url, status=200, headers=headers_map, body=b"")
    return ScanContext(target=url, response=response)


class CookieCheckTests(unittest.TestCase):
    def test_session_cookie_without_flags_is_medium(self):
        findings = cookies.check(make_context(["sessionid=abc; Path=/"]))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.id, "cookie-missing-flags")
        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertIn("HttpOnly", finding.evidence)
        self.assertIn("Secure", finding.evidence)
        self.assertIn("SameSite", finding.evidence)

    def test_fully_flagged_cookie_is_clean(self):
        findings = cookies.check(make_context(["sessionid=abc; HttpOnly; Secure; SameSite=Lax; Path=/"]))
        self.assertEqual(findings, [])

    def test_non_session_cookie_is_low(self):
        findings = cookies.check(make_context(["theme=dark; Path=/"]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_secure_flag_is_not_required_over_http(self):
        ctx = make_context(["sessionid=abc; HttpOnly; SameSite=Lax"], url="http://example.com/")
        self.assertEqual(cookies.check(ctx), [])

    def test_each_cookie_is_reported(self):
        findings = cookies.check(make_context(["sessionid=abc", "csrftoken=xyz"]))
        self.assertEqual(len(findings), 2)

    def test_invalid_samesite_value_is_flagged(self):
        findings = cookies.check(make_context(["sessionid=abc; HttpOnly; Secure; SameSite=Banana"]))
        self.assertEqual(len(findings), 1)
        self.assertIn("SameSite", findings[0].evidence)
