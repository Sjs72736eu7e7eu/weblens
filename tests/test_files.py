import unittest

from weblens.checks import files
from weblens.checks.base import ScanContext
from weblens.fetch import fetch
from weblens.model import Severity
from tests.helpers import TestServer, make_handler


def run_files(handler):
    with TestServer(handler) as server:
        response = fetch(server.url)
        ctx = ScanContext(target=server.url, response=response, workers=4)
        findings = files.check(ctx)
        return {finding.id: finding for finding in findings}, findings


GIT_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
ENV_FILE = "SECRET_KEY=abc123\nDEBUG=false\n"


class FileCheckTests(unittest.TestCase):
    def test_exposed_files_are_detected(self):
        handler = make_handler(
            {
                "/.git/config": (200, [("Content-Type", "text/plain")], GIT_CONFIG),
                "/.env": (200, [("Content-Type", "text/plain")], ENV_FILE),
            }
        )
        by_id, _ = run_files(handler)
        self.assertIn("exposed-git-config", by_id)
        self.assertIn("exposed-env-file", by_id)
        self.assertEqual(by_id["exposed-git-config"].severity, Severity.CRITICAL)
        self.assertEqual(by_id["exposed-env-file"].severity, Severity.CRITICAL)
        self.assertTrue(by_id["exposed-git-config"].url.endswith("/.git/config"))

    def test_clean_server_has_no_file_findings(self):
        by_id, findings = run_files(make_handler())
        self.assertEqual(findings, [])

    def test_soft_404_pages_do_not_trigger_findings(self):
        wildcard = lambda path: (  # noqa: E731
            200,
            [("Content-Type", "text/html")],
            f"<html><body>Sorry, {path} was not found</body></html>",
        )
        by_id, findings = run_files(make_handler(wildcard=wildcard))
        self.assertEqual(findings, [])

    def test_200_response_with_wrong_content_is_rejected(self):
        handler = make_handler({"/.git/config": (200, [("Content-Type", "text/html")], "<html>not found</html>")})
        by_id, findings = run_files(handler)
        self.assertNotIn("exposed-git-config", by_id)
        self.assertEqual(findings, [])

    def test_directory_listing_is_detected(self):
        handler = make_handler(
            {"/files/": (200, [("Content-Type", "text/html")], "<html><title>Index of /files</title></html>")}
        )
        by_id, _ = run_files(handler)
        self.assertIn("directory-listing-enabled", by_id)
        self.assertEqual(by_id["directory-listing-enabled"].severity, Severity.MEDIUM)

    def test_robots_txt_is_informational(self):
        handler = make_handler(
            {"/robots.txt": (200, [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /admin/\n")}
        )
        by_id, _ = run_files(handler)
        self.assertIn("robots-txt-present", by_id)
        self.assertEqual(by_id["robots-txt-present"].severity, Severity.INFO)
        self.assertIn("Disallow: /admin/", by_id["robots-txt-present"].evidence)

    def test_other_sensitive_files_are_detected(self):
        handler = make_handler(
            {
                "/backup.zip": (200, [("Content-Type", "application/zip")], b"PK\x03\x04rest-of-zip"),
                "/db.sql": (200, [("Content-Type", "text/plain")], "CREATE TABLE users (id int);"),
                "/openapi.json": (200, [("Content-Type", "application/json")], '{"openapi": "3.0.0"}'),
            }
        )
        by_id, _ = run_files(handler)
        self.assertIn("exposed-backup-zip", by_id)
        self.assertIn("exposed-sql-dump", by_id)
        self.assertIn("exposed-api-schema", by_id)
