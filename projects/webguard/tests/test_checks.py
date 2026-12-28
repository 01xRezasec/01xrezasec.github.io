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

    def test_invalid_or_duplicate_x_frame_options_are_not_accepted(self):
        invalid = (
            "", "ALLOW-FROM https://trusted.example", "ALLOWALL",
            "DENY, SAMEORIGIN", "SAMEORIGIN, DENY", "random",
        )
        for value in invalid:
            with self.subTest(value=value):
                names = self.finding_names({"X-Frame-Options": value})
                self.assertIn("Clickjacking protection", names)

        duplicate = [
            ("X-Frame-Options", "DENY"),
            ("X-Frame-Options", "SAMEORIGIN"),
        ]
        self.assertIn("Clickjacking protection", self.finding_names(duplicate))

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

    def test_csp_multiple_field_lines_are_all_analyzed(self):
        headers = [
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "script-src 'self' 'unsafe-eval'; frame-ancestors 'none'"),
        ]
        findings = assess_headers(headers, True)
        csp = next(item for item in findings if item["name"] == "Content-Security-Policy")
        self.assertIn("'unsafe-eval'", csp["details"])
        names = {item["name"] for item in findings}
        self.assertNotIn("Clickjacking protection", names)

    def test_csp_multiple_policies_do_not_overwrite_each_other(self):
        headers = [
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "img-src *"),
        ]
        findings = assess_headers(headers, True)
        csp = next(item for item in findings if item["name"] == "Content-Security-Policy")
        self.assertIn("*", csp["details"])

    def test_csp_keywords_are_matched_as_source_tokens_not_substrings(self):
        policies = (
            "report-uri https://example.test/'unsafe-inline'; default-src 'self'",
            "img-src https://cdn.example.test/*; script-src 'self'",
            "style-src unsafe-inline; script-src 'self'",
            "style-src 'self' 'unsafe-eval'; script-src 'self'",
        )
        for policy in policies:
            with self.subTest(policy=policy):
                names = self.finding_names({"Content-Security-Policy": policy})
                self.assertNotIn("Content-Security-Policy", names)

    def test_wildcard_source_and_relevant_unsafe_keywords_are_detected(self):
        policies = (
            "img-src *",
            "script-src 'self' 'unsafe-eval'",
            "style-src 'self' 'unsafe-inline'",
            "script-src-attr 'unsafe-inline'",
        )
        for policy in policies:
            with self.subTest(policy=policy):
                names = self.finding_names({"Content-Security-Policy": policy})
                self.assertIn("Content-Security-Policy", names)

    def test_first_duplicate_csp_directive_wins_for_keyword_analysis(self):
        policy = "script-src 'self'; script-src * 'unsafe-eval'"
        names = self.finding_names({"Content-Security-Policy": policy})
        self.assertNotIn("Content-Security-Policy", names)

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

    def test_duplicate_hsts_is_reported_as_ambiguous(self):
        headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Strict-Transport-Security", "max-age=0"),
        ]
        names = self.finding_names(headers)
        self.assertIn("Strict-Transport-Security", names)

    def test_legacy_xss_header_is_not_required(self):
        names = self.finding_names({"X-XSS-Protection": "1; mode=block"})
        self.assertNotIn("X-XSS-Protection", names)


    def test_html_report_escapes_all_untrusted_report_fields(self):
        result = {
            "version": "<img src=x>", "score": 75, "summary": "<script>alert(1)</script>",
            "target": "https://example.test/?q=<svg>", "final_url": "https://example.test/",
            "status_code": 200, "https": True,
            "timing": {
                "elapsed_seconds": 0.1, "request_timeout_seconds": 5.0,
                "total_timeout_seconds": None,
            },
            "resolved_addresses": ["127.0.0.1"],
            "redirects": [{
                "status": 302, "from": "https://a.test/?x=<script>",
                "to": "https://b.test/?x=\" onmouseover=\"alert(1)",
            }],
            "findings": [{
                "severity": "LOW", "name": "<iframe>", "details": "<img src=x onerror=alert(1)>",
                "recommendation": "<script>alert(2)</script>",
            }],
            "disclaimer": "<script>bad</script>",
        }
        report = render_html(result)
        self.assertNotIn("<script>", report)
        self.assertNotIn("<iframe>", report)
        self.assertNotIn("<img", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("&lt;iframe&gt;", report)

    def test_html_report_rejects_invalid_score_and_status(self):
        base = {
            "version": "0.1.0", "score": 101, "summary": "ok",
            "target": "https://example.com", "final_url": "https://example.com",
            "status_code": 200, "https": True,
            "timing": {
                "elapsed_seconds": 0.1, "request_timeout_seconds": 5.0,
                "total_timeout_seconds": 10.0,
            },
            "resolved_addresses": [], "redirects": [], "findings": [],
            "disclaimer": "test",
        }
        with self.assertRaisesRegex(ValueError, "score"):
            render_html(base)
        base["score"] = 80
        base["status_code"] = 999
        with self.assertRaisesRegex(ValueError, "status_code"):
            render_html(base)

    def test_html_report_rejects_malformed_finding(self):
        result = {
            "version": "0.1.0", "score": 80, "summary": "ok",
            "target": "https://example.com", "final_url": "https://example.com",
            "status_code": 200, "https": True,
            "timing": {
                "elapsed_seconds": 0.1, "request_timeout_seconds": 5.0,
                "total_timeout_seconds": 10.0,
            },
            "resolved_addresses": [], "redirects": [],
            "findings": [{"severity": "LOW"}], "disclaimer": "test",
        }
        with self.assertRaisesRegex(ValueError, "Finding field"):
            render_html(result)

    def test_html_report_renders_empty_findings_and_optional_total_budget(self):
        result = {
            "version": "0.1.0", "score": 100, "summary": "ok",
            "target": "https://example.com", "final_url": "https://example.com",
            "status_code": 204, "https": True,
            "timing": {
                "elapsed_seconds": 0.1, "request_timeout_seconds": 5.0,
                "total_timeout_seconds": None,
            },
            "resolved_addresses": [], "redirects": [], "findings": [],
            "disclaimer": "test",
        }
        report = render_html(result)
        self.assertIn("No findings were recorded.", report)
        self.assertIn("Not configured", report)
        self.assertIn("204", report)

    def test_html_report_escapes_untrusted_text(self):
        result = {
            "version": "0.1.0", "score": 90, "summary": "ok",
            "target": "https://example.com", "final_url": "https://example.com",
            "status_code": 200, "https": True,
            "timing": {
                "elapsed_seconds": 0.25,
                "request_timeout_seconds": 10.0,
                "total_timeout_seconds": 30.0,
            },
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
