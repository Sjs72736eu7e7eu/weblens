import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from weblens.checks import tls
from weblens.checks.base import ScanContext
from weblens.fetch import FetchResult
from weblens.model import Severity


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for TLS tests")
class TlsCheckTests(unittest.TestCase):
    def _start_tls_server(self, workdir):
        cert = Path(workdir) / "cert.pem"
        key = Path(workdir) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "30",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        return httpd, thread

    def test_self_signed_certificate_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            httpd, _thread = self._start_tls_server(tmp)
            try:
                port = httpd.server_address[1]
                target = f"https://127.0.0.1:{port}/"
                ctx = ScanContext(
                    target=target,
                    response=FetchResult(ok=True, url=target, status=200),
                    timeout=5,
                )
                findings = tls.check(ctx)
                ids = {finding.id for finding in findings}
                self.assertIn("tls-self-signed-certificate", ids)
                self.assertNotIn("tls-outdated-protocol", ids)
                self.assertNotIn("tls-connection-failed", ids)
                self.assertEqual(
                    next(f for f in findings if f.id == "tls-self-signed-certificate").severity,
                    Severity.HIGH,
                )
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_http_target_returns_no_findings(self):
        ctx = ScanContext(
            target="http://example.com/",
            response=FetchResult(ok=True, url="http://example.com/", status=200),
        )
        self.assertEqual(tls.check(ctx), [])
