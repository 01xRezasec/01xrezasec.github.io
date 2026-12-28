"""Real-socket integration tests for WebGuard's HTTP scanning flow."""

from __future__ import annotations

import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from webguard.scanner import RequestTimeoutError, ScanTimeoutError, scan


class HTTPTestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/fragment-loop":
            self.send_response(302)
            self.send_header("Location", "/fragment-loop#next")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/downgrade":
            self.send_response(302)
            self.send_header("Location", self.http_redirect_target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/secure")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path.startswith("/delay-redirect/"):
            delay = float(self.path.rsplit("/", 1)[1])
            time.sleep(delay)
            self.send_response(302)
            self.send_header("Location", f"/delay/{delay}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path.startswith("/delay/"):
            delay = float(self.path.rsplit("/", 1)[1])
            time.sleep(delay)

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        if self.path == "/duplicate-csp":
            self.send_header("Content-Security-Policy", "script-src 'self' 'unsafe-eval'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "2")
        self.end_headers()
        try:
            self.wfile.write(b"OK")
        except (BrokenPipeError, ConnectionResetError):
            # Expected when WebGuard closes a timed-out test connection.
            pass

    def log_message(self, _format, *_args):
        pass


class WebGuardHTTPIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), HTTPTestHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"
        HTTPTestHandler.http_redirect_target = f"{cls.base_url}/secure"

        cls.openssl = shutil.which("openssl")
        cls.https_server = None
        cls.https_thread = None
        cls.temp_dir = None
        if cls.openssl:
            cls.temp_dir = tempfile.TemporaryDirectory(prefix="webguard-tls-")
            cls.cert_path = Path(cls.temp_dir.name) / "localhost-cert.pem"
            cls.key_path = Path(cls.temp_dir.name) / "localhost-key.pem"
            subprocess.run(
                [
                    cls.openssl, "req", "-x509", "-newkey", "rsa:2048",
                    "-sha256", "-days", "1", "-nodes",
                    "-keyout", str(cls.key_path), "-out", str(cls.cert_path),
                    "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(cls.cert_path, cls.key_path)
            cls.https_server = ThreadingHTTPServer(
                ("127.0.0.1", 0), HTTPTestHandler
            )
            cls.https_server.socket = tls_context.wrap_socket(
                cls.https_server.socket, server_side=True
            )
            cls.https_thread = threading.Thread(
                target=cls.https_server.serve_forever, daemon=True
            )
            cls.https_thread.start()
            cls.https_url = f"https://127.0.0.1:{cls.https_server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        if cls.https_server is not None:
            cls.https_server.shutdown()
            cls.https_server.server_close()
            cls.https_thread.join(timeout=3)
        if cls.temp_dir is not None:
            cls.temp_dir.cleanup()

    def test_real_http_request_reports_header_passes_and_transport_info(self):
        result = scan(f"{self.base_url}/secure", allow_private=True)

        self.assertEqual(result["status_code"], 200)
        self.assertFalse(result["https"])
        self.assertEqual(result["redirects"], [])
        self.assertEqual(result["timing"]["request_timeout_seconds"], 10.0)
        passed_names = {item["name"] for item in result["passed_checks"]}
        self.assertIn("Content-Security-Policy", passed_names)
        self.assertIn("X-Content-Type-Options", passed_names)
        self.assertIn("Clickjacking protection", passed_names)
        self.assertIn("Referrer-Policy", passed_names)
        finding_names = {item["name"] for item in result["findings"]}
        self.assertNotIn("Content-Security-Policy", finding_names)
        self.assertNotIn("X-Content-Type-Options", finding_names)
        self.assertNotIn("Clickjacking protection", finding_names)
        observation_names = {
            item["name"] for item in result["informational_observations"]
        }
        self.assertIn("Unencrypted HTTP transport", observation_names)
        not_applicable_names = {
            item["name"] for item in result["not_applicable_checks"]
        }
        self.assertIn("Strict-Transport-Security", not_applicable_names)

    def test_preserves_and_analyzes_repeated_csp_response_headers(self):
        result = scan(f"{self.base_url}/duplicate-csp", allow_private=True)
        csp = next(
            item for item in result["findings"]
            if item["name"] == "Content-Security-Policy"
        )
        self.assertIn("'unsafe-eval'", csp["details"])
        names = {item["name"] for item in result["findings"]}
        self.assertNotIn("Clickjacking protection", names)

    def test_follows_redirect_and_scans_final_response(self):
        result = scan(f"{self.base_url}/redirect", allow_private=True)

        self.assertEqual(result["status_code"], 200)
        self.assertEqual(len(result["redirects"]), 1)
        self.assertEqual(result["redirects"][0]["status"], 302)
        self.assertEqual(result["final_url"], f"{self.base_url}/secure")

    def test_detects_redirect_loop(self):
        with self.assertRaisesRegex(ValueError, "Redirect loop detected"):
            scan(f"{self.base_url}/loop", allow_private=True)

    def test_redirect_loop_detection_ignores_url_fragments(self):
        with self.assertRaisesRegex(ValueError, "Redirect loop detected"):
            scan(f"{self.base_url}/fragment-loop", allow_private=True)

    def test_enforces_maximum_redirect_count(self):
        with self.assertRaisesRegex(ValueError, "Maximum redirect count reached"):
            scan(
                f"{self.base_url}/redirect",
                allow_private=True,
                max_redirects=0,
            )

    def test_blocks_loopback_without_explicit_lab_override(self):
        with self.assertRaisesRegex(ValueError, "non-public address"):
            scan(f"{self.base_url}/secure")

    def test_per_operation_timeout_is_distinct_from_total_deadline(self):
        with self.assertRaises(RequestTimeoutError):
            scan(
                f"{self.base_url}/delay/0.20",
                timeout=0.05,
                total_timeout=1.0,
                allow_private=True,
            )

    def test_total_deadline_covers_slow_response(self):
        with self.assertRaises(ScanTimeoutError):
            scan(
                f"{self.base_url}/delay/0.20",
                timeout=1.0,
                total_timeout=0.10,
                allow_private=True,
            )

    def test_total_deadline_is_shared_across_redirects(self):
        # Each response is individually faster than the per-operation timeout,
        # but the combined chain exceeds the overall budget.
        with self.assertRaises(ScanTimeoutError):
            scan(
                f"{self.base_url}/delay-redirect/0.08",
                timeout=0.5,
                total_timeout=0.12,
                allow_private=True,
            )

    def test_total_timeout_must_be_positive_and_finite(self):
        for value in (0, -1, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    scan(
                        f"{self.base_url}/secure",
                        total_timeout=value,
                        allow_private=True,
                    )

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is required for TLS integration tests")
    def test_real_https_request_records_verified_tls_transport(self):
        trusted_context = ssl.create_default_context(cafile=str(self.cert_path))
        with patch("webguard.scanner.ssl.create_default_context",
                   return_value=trusted_context):
            result = scan(f"{self.https_url}/secure", allow_private=True)

        self.assertEqual(result["status_code"], 200)
        self.assertTrue(result["https"])
        passed_ids = {item["id"] for item in result["passed_checks"]}
        self.assertIn("transport.https", passed_ids)
        self.assertIn("transport.tls_certificate_validation", passed_ids)
        finding_names = {item["name"] for item in result["findings"]}
        self.assertNotIn("Content-Security-Policy", finding_names)
        self.assertNotIn("X-Content-Type-Options", finding_names)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is required for TLS integration tests")
    def test_detects_https_to_http_redirect_downgrade(self):
        trusted_context = ssl.create_default_context(cafile=str(self.cert_path))
        with patch("webguard.scanner.ssl.create_default_context",
                   return_value=trusted_context):
            result = scan(f"{self.https_url}/downgrade", allow_private=True)

        downgrade = [
            item for item in result["findings"]
            if item["id"] == "transport.https_downgrade"
        ]
        self.assertEqual(len(downgrade), 1)
        self.assertEqual(downgrade[0]["severity"], "MEDIUM")
        self.assertFalse(result["https"])

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is required for TLS integration tests")
    def test_rejects_untrusted_test_certificate(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            scan(f"{self.https_url}/secure", allow_private=True)


if __name__ == "__main__":
    unittest.main()
