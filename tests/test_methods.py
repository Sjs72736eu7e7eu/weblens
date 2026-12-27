import unittest

from weblens.checks import methods
from weblens.checks.base import ScanContext
from weblens.fetch import fetch
from weblens.model import Severity
from tests.helpers import TestServer, make_handler


def run_methods(options_allow):
    handler = make_handler({"/": (200, [], "<html></html>")}, options_allow=options_allow)
    with TestServer(handler) as server:
        response = fetch(server.url)
        ctx = ScanContext(target=server.url, response=response)
        return methods.check(ctx)


class MethodCheckTests(unittest.TestCase):
    def test_trace_is_flagged(self):
        findings = run_methods("GET, POST, OPTIONS, TRACE")
        self.assertEqual([f.id for f in findings], ["trace-method-enabled"])
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_risky_write_methods_are_flagged(self):
        findings = run_methods("GET, POST, PUT, DELETE")
        self.assertEqual([f.id for f in findings], ["risky-methods-advertised"])
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_safe_methods_are_clean(self):
        self.assertEqual(run_methods("GET, HEAD, OPTIONS"), [])
