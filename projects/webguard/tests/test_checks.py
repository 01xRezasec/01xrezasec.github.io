import unittest

from webguard.checks import assess_headers
from webguard.report import render_html


def outcomes(headers, is_https=True):
    return {item["id"]: item for item in assess_headers(headers, is_https)}


def report_fixture(**overrides):
    result = {
        "version": "0.2.0",
        "score": 85,
        "summary": "WebGuard assessment",
        "target": "https://example.test/",
        "final_url": "https://example.test/",
        "status_code": 200,
        "https": True,
        "timing": {
            "elapsed_seconds": 0.1,
            "request_timeout_seconds": 5.0,
            "total_timeout_seconds": 10.0,
        },
        "resolved_addresses": ["93.184.216.34"],
        "redirects": [],
        "passed_checks": [
            {"id": "header.hsts", "name": "Strict-Transport-Security",
             "details": "HSTS max-age=31536000"}
        ],
        "findings": [
            {"id": "header.csp", "severity": "HIGH",
             "name": "Content-Security-Policy", "details": "Missing",
             "recommendation": "Define a policy"}
        ],
        "informational_observations": [],
        "not_applicable_checks": [],
        "disclaimer": "Preliminary passive assessment only.",
    }
    result.update(overrides)
    return result


class HeaderChecksTests(unittest.TestCase):
    def test_missing_headers_are_reported(self):
        checks = outcomes({})
        self.assertEqual(checks["header.csp"]["status"], "FAIL")
        self.assertEqual(checks["header.hsts"]["status"], "FAIL")
        self.assertEqual(checks["header.x_content_type_options"]["status"], "FAIL")

    def test_hsts_is_not_applicable_on_http(self):
        checks = outcomes({}, is_https=False)
        self.assertEqual(checks["header.hsts"]["status"], "NOT_APPLICABLE")
        self.assertNotIn("header.hsts", {
            item["id"] for item in checks.values() if item["status"] == "FAIL"
        })

    def test_valid_hsts_includes_observed_value(self):
        check = outcomes(
            {"Strict-Transport-Security": "max-age=31536000"}, True
        )["header.hsts"]
        self.assertEqual(check["status"], "PASS")
        self.assertIn("max-age=31536000", check["evidence"])

    def test_hsts_zero_or_malformed_max_age_fails(self):
        for value in ("max-age=0", "max-age=abc", "includeSubDomains"):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"Strict-Transport-Security": value})["header.hsts"]["status"],
                    "FAIL",
                )

    def test_duplicate_hsts_is_reported_as_ambiguous(self):
        headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Strict-Transport-Security", "max-age=0"),
        ]
        self.assertEqual(outcomes(headers)["header.hsts"]["status"], "FAIL")

    def test_existing_controls_are_recognized_as_passed(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
            "X-Frame-Options": "DENY",
        }
        checks = outcomes(headers)
        for check_id in (
            "header.csp", "header.hsts", "header.x_content_type_options",
            "header.clickjacking", "header.referrer_policy",
            "header.permissions_policy",
        ):
            with self.subTest(check_id=check_id):
                self.assertEqual(checks[check_id]["status"], "PASS")

    def test_csp_with_selected_weak_tokens_fails(self):
        policies = (
            "img-src *",
            "script-src 'self' 'unsafe-eval'",
            "style-src 'self' 'unsafe-inline'",
            "script-src-attr 'unsafe-inline'",
        )
        for policy in policies:
            with self.subTest(policy=policy):
                self.assertEqual(
                    outcomes({"Content-Security-Policy": policy})["header.csp"]["status"],
                    "FAIL",
                )

    def test_csp_multiple_field_lines_are_all_analyzed(self):
        headers = [
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "script-src 'self' 'unsafe-eval'; frame-ancestors 'none'"),
        ]
        checks = outcomes(headers)
        self.assertEqual(checks["header.csp"]["status"], "FAIL")
        self.assertEqual(checks["header.clickjacking"]["status"], "PASS")
        self.assertIn("'unsafe-eval'", checks["header.csp"]["evidence"])

    def test_csp_without_flagged_tokens_passes_with_explicit_limitation(self):
        check = outcomes({
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"
        })["header.csp"]
        self.assertEqual(check["status"], "PASS")
        self.assertIn("not validated", check["evidence"])

    def test_frame_ancestors_must_be_a_nonempty_directive(self):
        for policy in (
            "default-src frame-ancestors; script-src 'self'",
            "frame-ancestors",
            "default-src 'self'; frame-ancestors ; img-src *",
            "frame-ancestors; frame-ancestors 'none'",
        ):
            with self.subTest(policy=policy):
                self.assertEqual(
                    outcomes({"Content-Security-Policy": policy})["header.clickjacking"]["status"],
                    "FAIL",
                )

    def test_valid_x_frame_options_values_are_accepted(self):
        for value in ("DENY", "SAMEORIGIN", "deny", "SameOrigin"):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"X-Frame-Options": value})["header.clickjacking"]["status"],
                    "PASS",
                )

    def test_invalid_or_duplicate_x_frame_options_are_rejected(self):
        for value in ("", "ALLOW-FROM https://trusted.example", "DENY, SAMEORIGIN", "random"):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"X-Frame-Options": value})["header.clickjacking"]["status"],
                    "FAIL",
                )
        duplicate = [("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")]
        self.assertEqual(
            outcomes(duplicate)["header.clickjacking"]["status"], "FAIL"
        )

    def test_referrer_policy_recognizes_last_supported_token(self):
        check = outcomes({
            "Referrer-Policy": "unsafe-url, strict-origin-when-cross-origin"
        })["header.referrer_policy"]
        self.assertEqual(check["status"], "PASS")
        self.assertIn("strict-origin-when-cross-origin", check["evidence"])

    def test_permissive_and_invalid_referrer_policy_fail(self):
        for value in ("unsafe-url", "no-referrer-when-downgrade", "unknown-policy"):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"Referrer-Policy": value})["header.referrer_policy"]["status"],
                    "FAIL",
                )

    def test_permissions_policy_presence_is_not_full_policy_validation(self):
        check = outcomes({"Permissions-Policy": "camera=()"})["header.permissions_policy"]
        self.assertEqual(check["status"], "PASS")
        self.assertIn("not fully validated", check["evidence"])

    def test_server_disclosure_is_a_finding(self):
        checks = outcomes({"Server": "GitHub.com"})
        self.assertEqual(checks["header.disclosure.server"]["status"], "FAIL")
        self.assertIn("GitHub.com", checks["header.disclosure.server"]["evidence"])

    def test_absence_of_server_disclosure_is_passed(self):
        self.assertEqual(
            outcomes({})["header.server_disclosure"]["status"], "PASS"
        )

    def test_empty_or_unrecognized_csp_does_not_pass(self):
        for value in ("", " ; ; ", "@@@ 'self'", "made-up-directive value"):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"Content-Security-Policy": value})["header.csp"]["status"],
                    "FAIL",
                )

    def test_reporting_only_csp_does_not_count_as_an_enforcing_policy(self):
        for value in ("report-uri /csp-report", "report-to csp-endpoint"):
            with self.subTest(value=value):
                check = outcomes({"Content-Security-Policy": value})["header.csp"]
                self.assertEqual(check["status"], "FAIL")
                self.assertIn("no non-empty enforcing directive", check["evidence"])

    def test_unsafe_inline_is_ignored_when_script_nonce_or_hash_is_present(self):
        policies = (
            "script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'",
            "script-src 'self' 'unsafe-inline' 'sha256-AbCdEf=='",
        )
        for policy in policies:
            with self.subTest(policy=policy):
                self.assertEqual(
                    outcomes({"Content-Security-Policy": policy})["header.csp"]["status"],
                    "PASS",
                )

    def test_unsafe_inline_in_attribute_directive_remains_flagged(self):
        check = outcomes({
            "Content-Security-Policy": "script-src-attr 'unsafe-inline' 'nonce-r4nd0m'"
        })["header.csp"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("'unsafe-inline'", check["evidence"])

    def test_csp_default_src_fallback_is_checked_for_inline_and_eval(self):
        check = outcomes({
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
        })["header.csp"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("'unsafe-inline'", check["evidence"])
        self.assertIn("'unsafe-eval'", check["evidence"])

    def test_specific_script_and_style_directives_override_default_src(self):
        check = outcomes({
            "Content-Security-Policy": (
                "default-src 'self' 'unsafe-inline'; "
                "script-src 'self'; style-src 'self'"
            )
        })["header.csp"]
        self.assertEqual(check["status"], "PASS")

    def test_wildcard_in_form_action_is_detected(self):
        check = outcomes({
            "Content-Security-Policy": "form-action *"
        })["header.csp"]
        self.assertEqual(check["status"], "FAIL")
        self.assertIn("*", check["evidence"])

    def test_hsts_duplicate_max_age_is_rejected_in_either_order(self):
        for value in (
            "max-age=31536000; max-age=0",
            "max-age=0; max-age=31536000",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"Strict-Transport-Security": value})["header.hsts"]["status"],
                    "FAIL",
                )

    def test_hsts_duplicate_or_malformed_flags_are_rejected(self):
        for value in (
            "max-age=31536000; includeSubDomains; includeSubDomains",
            "max-age=31536000; preload=true",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    outcomes({"Strict-Transport-Security": value})["header.hsts"]["status"],
                    "FAIL",
                )

    def test_hsts_unknown_extension_directive_does_not_invalidate_max_age(self):
        check = outcomes({
            "Strict-Transport-Security": "max-age=31536000; future-directive=value"
        })["header.hsts"]
        self.assertEqual(check["status"], "PASS")

    def test_hsts_valid_flags_are_accepted_once(self):
        check = outcomes({
            "Strict-Transport-Security": (
                "max-age=31536000; includeSubDomains; preload"
            )
        })["header.hsts"]
        self.assertEqual(check["status"], "PASS")


class HTMLReportTests(unittest.TestCase):
    def test_html_report_renders_all_result_groups(self):
        result = report_fixture(
            informational_observations=[
                {"id": "transport.http", "severity": "INFO",
                 "name": "Unencrypted HTTP", "details": "HTTP observed",
                 "recommendation": "Use HTTPS"}
            ],
            not_applicable_checks=[
                {"id": "tls.na", "name": "TLS validation",
                 "details": "HTTP target"}
            ],
        )
        report = render_html(result)
        self.assertIn("Passed Checks", report)
        self.assertIn("Security Findings", report)
        self.assertIn("Informational Observations", report)
        self.assertIn("Not Applicable", report)
        self.assertIn("HSTS max-age=31536000", report)
        self.assertIn("Unencrypted HTTP", report)

    def test_html_report_escapes_all_untrusted_report_fields(self):
        result = report_fixture(
            score=97,
            version="<img src=x>",
            summary="<script>alert(1)</script>",
            target="https://example.test/?q=<svg>",
            passed_checks=[
                {"id": "x", "name": "<iframe>", "details": "<img src=x>"}
            ],
            findings=[{
                "id": "bad", "severity": "LOW", "name": "<script>",
                "details": "<img src=x onerror=alert(1)>",
                "recommendation": "<script>alert(2)</script>",
            }],
            informational_observations=[{
                "id": "info", "severity": "INFO", "name": "<svg>",
                "details": "<script>bad</script>", "recommendation": "safe",
            }],
            not_applicable_checks=[],
            disclaimer="<script>bad</script>",
        )
        report = render_html(result)
        self.assertNotIn("<script>", report)
        self.assertNotIn("<iframe>", report)
        self.assertNotIn("<img", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("&lt;iframe&gt;", report)

    def test_html_report_rejects_invalid_score_and_status(self):
        result = report_fixture(score=101)
        with self.assertRaisesRegex(ValueError, "score"):
            render_html(result)
        result["score"] = 80
        result["status_code"] = 999
        with self.assertRaisesRegex(ValueError, "status_code"):
            render_html(result)

    def test_html_report_rejects_malformed_passed_check(self):
        result = report_fixture(passed_checks=[{"name": "incomplete"}])
        with self.assertRaisesRegex(ValueError, "Passed checks field"):
            render_html(result)

    def test_html_report_rejects_malformed_finding(self):
        result = report_fixture(findings=[{"severity": "LOW"}])
        with self.assertRaisesRegex(ValueError, "Findings field"):
            render_html(result)

    def test_html_report_handles_empty_groups_and_optional_total_budget(self):
        result = report_fixture(
            score=100,
            findings=[],
            passed_checks=[],
            informational_observations=[],
            not_applicable_checks=[],
        )
        result["timing"]["total_timeout_seconds"] = None
        report = render_html(result)
        self.assertIn("No passed checks recorded.", report)
        self.assertIn("No findings recorded.", report)
        self.assertIn("Not configured", report)

    def test_html_report_rejects_unknown_finding_severity(self):
        result = report_fixture(findings=[{
            "id": "bad", "severity": "CRITICAL?", "name": "Finding",
            "details": "Evidence", "recommendation": "Fix it",
        }])
        with self.assertRaisesRegex(ValueError, "severity"):
            render_html(result)

    def test_html_report_rejects_score_inconsistent_with_findings(self):
        result = report_fixture(score=84)
        with self.assertRaisesRegex(ValueError, "does not match"):
            render_html(result)

    def test_html_report_rejects_non_redirect_status(self):
        result = report_fixture(redirects=[{
            "status": 200, "from": "https://example.test/",
            "to": "https://other.test/",
        }])
        with self.assertRaisesRegex(ValueError, "redirect status"):
            render_html(result)

    def test_html_report_rejects_invalid_redirect_url_and_ip(self):
        bad_redirect = report_fixture(redirects=[{
            "status": 302, "from": "javascript:alert(1)",
            "to": "https://example.test/",
        }])
        with self.assertRaisesRegex(ValueError, "absolute HTTP"):
            render_html(bad_redirect)

        bad_ip = report_fixture(resolved_addresses=["not-an-ip"])
        with self.assertRaisesRegex(ValueError, "valid IP"):
            render_html(bad_ip)

    def test_empty_not_applicable_group_renders_none_without_fake_table_row(self):
        report = render_html(report_fixture(not_applicable_checks=[]))
        self.assertIn("<h2>Not Applicable</h2><p>None.</p>", report)
        self.assertNotIn("No not-applicable checks recorded.", report)


if __name__ == "__main__":
    unittest.main()
