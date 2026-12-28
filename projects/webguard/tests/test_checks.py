import unittest

from webguard.checks import assess_headers
from webguard.report import render_html


class HeaderChecksTests(unittest.TestCase):
    def test_missing_headers_are_reported(self):
        findings = assess_headers({}, True)
        names = {item["name"] for item in findings}
        self.assertIn("Content-Security-Policy", names)
        self.assertIn("Strict-Transport-Security", names)
        self.assertIn("X-Content-Type-Options", names)

    def test_hsts_not_required_for_http(self):
        findings = assess_headers({}, False)
        names = {item["name"] for item in findings}
        self.assertNotIn("Strict-Transport-Security", names)

    def test_existing_controls_are_recognized(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
        }
        findings = assess_headers(headers, True)
        names = {item["name"] for item in findings}
        self.assertNotIn("Strict-Transport-Security", names)
        self.assertNotIn("X-Content-Type-Options", names)
        self.assertNotIn("Clickjacking protection", names)

    def test_legacy_xss_header_is_not_required(self):
        findings = assess_headers({"X-XSS-Protection": "1; mode=block"}, True)
        names = {item["name"] for item in findings}
        self.assertNotIn("X-XSS-Protection", names)

    def test_html_report_escapes_untrusted_text(self):
        result = {
            "version": "0.1.0", "score": 90, "summary": "ok",
            "target": "https://example.com", "final_url": "https://example.com",
            "resolved_addresses": ["93.184.216.34"], "redirects": [],
            "findings": [{
                "severity": "LOW", "name": "<script>", "details": "<img src=x>",
                "recommendation": "safe",
            }],
            "disclaimer": "test",
        }
        report = render_html(result)
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)


if __name__ == "__main__":
    unittest.main()
