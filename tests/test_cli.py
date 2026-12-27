import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tests.helpers import TestServer, make_handler
from tests.test_scanner import HARDENED_ROUTES, VULN_ROUTES
from weblens.cli import main


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_checks_command_lists_checks(self):
        code, out, _ = run_cli(["checks"])
        self.assertEqual(code, 0)
        for name in ("headers", "cookies", "cors", "files", "methods", "tls"):
            self.assertIn(name, out)

    def test_scan_writes_json_and_markdown_reports(self):
        handler = make_handler(VULN_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server, tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            md_path = Path(tmp) / "report.md"
            code, out, err = run_cli(
                [
                    "scan",
                    server.url,
                    "--json",
                    str(json_path),
                    "--md",
                    str(md_path),
                    "--no-color",
                    "--quiet",
                    "--timeout",
                    "5",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertIn("score", out)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["tool"], "weblens")
            self.assertTrue(any(f["id"] == "exposed-git-config" for f in data["findings"]))
            self.assertIn("# WebLens scan report", md_path.read_text(encoding="utf-8"))

    def test_fail_on_threshold_returns_two(self):
        handler = make_handler(VULN_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            code, _, _ = run_cli(["scan", server.url, "--quiet", "--fail-on", "critical", "--timeout", "5"])
            self.assertEqual(code, 2)

    def test_fail_on_threshold_passes_for_clean_target(self):
        handler = make_handler(HARDENED_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            code, _, _ = run_cli(["scan", server.url, "--quiet", "--fail-on", "high", "--timeout", "5"])
            self.assertEqual(code, 0)

    def test_unknown_check_is_a_user_error(self):
        code, _, err = run_cli(["scan", "http://127.0.0.1:1", "--checks", "nope"])
        self.assertEqual(code, 1)
        self.assertIn("unknown checks", err)

    def test_unreachable_target_is_a_user_error(self):
        code, _, err = run_cli(["scan", "http://127.0.0.1:1", "--timeout", "1"])
        self.assertEqual(code, 1)
        self.assertIn("could not reach", err)

    def test_full_terminal_output_contains_findings(self):
        handler = make_handler(VULN_ROUTES, options_allow="GET, OPTIONS")
        with TestServer(handler) as server:
            code, out, _ = run_cli(["scan", server.url, "--no-color", "--timeout", "5"])
        self.assertEqual(code, 0)
        self.assertIn("Exposed Git configuration", out)
        self.assertIn("grade F", out)
