"""Deterministic finding-weight score calculation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

SEVERITY_DEDUCTIONS = {
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}


def calculate_score(findings: Sequence[Mapping[str, Any]]) -> int:
    """Calculate the documented heuristic score from validated findings.

    Unknown or malformed severities fail closed instead of silently receiving
    a zero deduction.
    """
    if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
        raise ValueError("findings must be a sequence of finding mappings.")

    deduction = 0
    for index, finding in enumerate(findings):
        if not isinstance(finding, Mapping):
            raise ValueError(f"Finding at index {index} must be a mapping.")
        severity = finding.get("severity")
        if not isinstance(severity, str) or severity not in SEVERITY_DEDUCTIONS:
            raise ValueError(
                f"Finding at index {index} has an unsupported severity."
            )
        deduction += SEVERITY_DEDUCTIONS[severity]

    return max(0, 100 - deduction)
