import unittest

from webguard.scoring import calculate_score


class ScoreEngineTests(unittest.TestCase):
    def test_uses_documented_severity_deductions(self):
        findings = [
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
            {"severity": "INFO"},
        ]
        self.assertEqual(calculate_score(findings), 74)

    def test_score_is_floored_at_zero(self):
        findings = [{"severity": "HIGH"} for _ in range(8)]
        self.assertEqual(calculate_score(findings), 0)

    def test_empty_findings_produce_full_score(self):
        self.assertEqual(calculate_score([]), 100)

    def test_unknown_severity_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "unsupported severity"):
            calculate_score([{"severity": "CRITICAL"}])

    def test_malformed_finding_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "must be a mapping"):
            calculate_score(["not-a-finding"])

    def test_non_sequence_input_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "sequence"):
            calculate_score("HIGH")


if __name__ == "__main__":
    unittest.main()
