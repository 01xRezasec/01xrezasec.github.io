"""Real-socket integration tests for WebGuard's HTTP scanning flow."""

from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from webguard.scanner import scan


class HTTPTestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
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

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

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

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def test_real_http_request_receives_status_and_headers(self):
        result = scan(f"{self.base_url}/secure", allow_private=True)

        self.assertEqual(result["status_code"], 200)
        self.assertFalse(result["https"])
        self.assertEqual(result["redirects"], [])
        finding_names = {item["name"] for item in result["findings"]}
        self.assertNotIn("Content-Security-Policy", finding_names)
        self.assertNotIn("X-Content-Type-Options", finding_names)
        self.assertNotIn("Clickjacking protection", finding_names)
        self.assertNotIn("Referrer-Policy", finding_names)

    def test_follows_redirect_and_scans_final_response(self):
        result = scan(f"{self.base_url}/redirect", allow_private=True)

        self.assertEqual(result["status_code"], 200)
        self.assertEqual(len(result["redirects"]), 1)
        self.assertEqual(result["redirects"][0]["status"], 302)
        self.assertEqual(result["final_url"], f"{self.base_url}/secure")

    def test_detects_redirect_loop(self):
        with self.assertRaisesRegex(ValueError, "Redirect loop detected"):
            scan(f"{self.base_url}/loop", allow_private=True)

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


if __name__ == "__main__":
    unittest.main()
