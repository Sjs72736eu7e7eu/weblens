import json
import unittest

from weblens.model import Finding, Severity
from weblens.report import render_markdown, render_terminal, to_json
from weblens.scanner import ScanResult


def make_result(findings):
    return ScanResult(
        target="https://example.com",
        final_url="https://example.com/",
        status=200,
        scanned_at="2026-01-01T00:00:00Z",
        elapsed_ms=123.4,
        findings=findings,
        score=74,
        grade="C",
    )


SAMPLE = [
    Finding(
        id="missing-csp",
        title="Missing Content-Security-Policy header",
        severity=Severity.HIGH,
        description="No CSP.",
        remediation="Add a CSP.",
        evidence="header absent",
        url="https://example.com/",
        check="headers",
    ),
    Finding(
        id="robots-txt-present",
        title="robots.txt is present",
        severity=Severity.INFO,
        description="Robots file.",
        remediation="Do not rely on robots.txt.",
        evidence="Disallow: /admin/",
        url="https://example.com/robots.txt",
        check="files",
    ),
]


class ReportTests(unittest.TestCase):
    def test_markdown_contains_summary_and_findings(self):
        text = render_markdown(make_result(SAMPLE))
        self.assertIn("# WebLens scan report", text)
        self.assertIn("74/100", text)
        self.assertIn("grade **C**", text)
        self.assertIn("Missing Content-Security-Policy header", text)
        self.assertIn("Add a CSP.", text)
        self.assertIn("| high | 1 |", text)

    def test_markdown_for_clean_result(self):
        text = render_markdown(make_result([]))
        self.assertIn("No findings", text)

    def test_terminal_output_contains_score_and_findings(self):
        text = render_terminal(make_result(SAMPLE), colorize=False)
        self.assertIn("74/100 (grade C)", text)
        self.assertIn("missing-csp", text)
        self.assertIn("Missing Content-Security-Policy header", text)

    def test_terminal_colorize_adds_ansi_codes(self):
        text = render_terminal(make_result(SAMPLE), colorize=True)
        self.assertIn("\x1b[", text)

    def test_to_json_is_valid_and_complete(self):
        data = json.loads(to_json(make_result(SAMPLE)))
        self.assertEqual(data["score"], 74)
        self.assertEqual(data["counts"]["high"], 1)
        self.assertEqual(data["findings"][0]["id"], "missing-csp")
