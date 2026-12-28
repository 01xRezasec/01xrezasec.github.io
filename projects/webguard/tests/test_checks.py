import unittest

from webguard.checks import assess_headers
from webguard.report import render_html


class HeaderChecksTests(unittest.TestCase):
    def finding_names(self, headers):
        return {item["name"] for item in assess_headers(headers, True)}

    def test_missing_headers_are_reported(self):
        names = self.finding_names({})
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
        names = self.finding_names(headers)
        self.assertNotIn("Strict-Transport-Security", names)
        self.assertNotIn("X-Content-Type-Options", names)
        self.assertNotIn("Clickjacking protection", names)

    def test_valid_x_frame_options_values_are_accepted_case_insensitively(self):
        for value in ("DENY", "SAMEORIGIN", "deny", "SameOrigin"):
            with self.subTest(value=value):
                names = self.finding_names({"X-Frame-Options": value})
                self.assertNotIn("Clickjacking protection", names)

    def test_invalid_x_frame_options_values_are_not_accepted(self):
        for value in ("", "ALLOW-FROM https://trusted.example", "ALLOWALL",
                      "DENY, SAMEORIGIN", "SAMEORIGIN, DENY", "random"):
            with self.subTest(value=value):
                names = self.finding_names({"X-Frame-Options": value})
                self.assertIn("Clickjacking protection", names)

    def test_frame_ancestors_is_matched_as_a_directive_name(self):
        valid_policies = (
            "default-src 'self'; frame-ancestors 'none'",
            "frame-ancestors https://trusted.example",
            "default-src 'self'; FRAME-ANCESTORS 'self' https://trusted.example",
        )
        for policy in valid_policies:
            with self.subTest(policy=policy):
                names = self.finding_names({"Content-Security-Policy": policy})
                self.assertNotIn("Clickjacking protection", names)

    def test_frame_ancestors_substring_in_another_directive_does_not_count(self):
        policy = "default-src frame-ancestors; script-src 'self'"
        names = self.finding_names({"Content-Security-Policy": policy})
        self.assertIn("Clickjacking protection", names)

    def test_empty_frame_ancestors_does_not_count_as_protection(self):
        for policy in ("frame-ancestors", "default-src 'self'; frame-ancestors ; img-src *"):
            with self.subTest(policy=policy):
                names = self.finding_names({"Content-Security-Policy": policy})
                self.assertIn("Clickjacking protection", names)

    def test_first_duplicate_frame_ancestors_directive_is_used(self):
        policy = "frame-ancestors; frame-ancestors 'none'"
        names = self.finding_names({"Content-Security-Policy": policy})
        self.assertIn("Clickjacking protection", names)

    def test_hsts_max_age_allows_legal_whitespace(self):
        findings = assess_headers(
            {"Strict-Transport-Security": "max-age = 31536000"}, True
        )
        names = {item["name"] for item in findings}
        self.assertNotIn("Strict-Transport-Security", names)

    def test_hsts_zero_or_malformed_max_age_is_reported(self):
        for value in ("max-age=0", "max-age=abc", "includeSubDomains"):
            with self.subTest(value=value):
                names = self.finding_names({"Strict-Transport-Security": value})
                self.assertIn("Strict-Transport-Security", names)

    def test_legacy_xss_header_is_not_required(self):
        names = self.finding_names({"X-XSS-Protection": "1; mode=block"})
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
