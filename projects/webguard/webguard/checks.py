"""Security-header checks. These are heuristic signals, not proof of security."""

from __future__ import annotations

import re
from collections.abc import Mapping


def _has_valid_frame_ancestors(csp: str) -> bool:
    """Return whether CSP contains a non-empty frame-ancestors directive.

    This deliberately checks directive structure and presence, not whether the
    supplied source expressions are appropriate for the application's threat
    model or actually block every unwanted ancestor.
    """
    for raw_directive in csp.split(";"):
        parts = raw_directive.strip().split()
        if not parts or parts[0].lower() != "frame-ancestors":
            continue
        # CSP processing uses the first occurrence of a directive name.
        return len(parts) > 1
    return False


def _has_valid_x_frame_options(value: str) -> bool:
    """Recognize the interoperable X-Frame-Options values.

    ALLOW-FROM is intentionally not accepted: it is obsolete and not
    interoperably supported by modern browsers.
    """
    return value.strip().upper() in {"DENY", "SAMEORIGIN"}


def assess_headers(headers: Mapping[str, str], is_https: bool) -> list[dict[str, str]]:
    normalized = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    findings: list[dict[str, str]] = []

    def add(name: str, severity: str, details: str, recommendation: str) -> None:
        findings.append({
            "name": name,
            "severity": severity,
            "details": details,
            "recommendation": recommendation,
        })

    csp = normalized.get("content-security-policy", "")
    if not csp:
        add("Content-Security-Policy", "HIGH",
            "No enforcing CSP header was observed.",
            "Define a restrictive policy based on the site's actual resources; avoid unsafe-inline and unsafe-eval where possible.")
    else:
        weak_tokens = [
            token for token in ("'unsafe-inline'", "'unsafe-eval'", "*")
            if token in csp.lower()
        ]
        if weak_tokens:
            add("Content-Security-Policy", "MEDIUM",
                "CSP contains potentially broad/unsafe token(s): " + ", ".join(weak_tokens) + ".",
                "Review every directive against application behavior; consider nonces or hashes and a report-only rollout.")

    if is_https:
        hsts = normalized.get("strict-transport-security")
        if not hsts:
            add("Strict-Transport-Security", "MEDIUM",
                "HTTPS response did not include HSTS.",
                "After confirming HTTPS works across the domain, consider max-age and carefully evaluate includeSubDomains.")
        else:
            max_age = re.search(r"(?:^|;)\\s*max-age\\s*=\\s*(\\d+)\\s*(?:;|$)", hsts, re.IGNORECASE)
            if not max_age or int(max_age.group(1)) == 0:
                add("Strict-Transport-Security", "MEDIUM",
                    "HSTS is present but does not contain a valid positive max-age directive.",
                    "Set a positive max-age after confirming HTTPS works across the domain; carefully evaluate includeSubDomains and preload.")

    elif "strict-transport-security" in normalized:
        add("Strict-Transport-Security", "INFO",
            "HSTS was sent over HTTP and will be ignored by browsers.",
            "Serve HSTS on HTTPS responses.")

    if normalized.get("x-content-type-options", "").lower() != "nosniff":
        add("X-Content-Type-Options", "MEDIUM",
            "The response did not set X-Content-Type-Options: nosniff.",
            "Set X-Content-Type-Options: nosniff and use correct Content-Type values.")

    x_frame_options = normalized.get("x-frame-options", "")
    has_xfo = _has_valid_x_frame_options(x_frame_options)
    has_frame_ancestors = _has_valid_frame_ancestors(csp)
    if not has_xfo and not has_frame_ancestors:
        add("Clickjacking protection", "MEDIUM",
            "No valid X-Frame-Options value or non-empty CSP frame-ancestors directive was observed.",
            "Use CSP frame-ancestors with an explicit, application-appropriate ancestor policy; retain X-Frame-Options: DENY or SAMEORIGIN for legacy browser support.")

    referrer = normalized.get("referrer-policy", "").lower()
    if not referrer:
        add("Referrer-Policy", "LOW",
            "No Referrer-Policy header was observed.",
            "Set a deliberate policy such as strict-origin-when-cross-origin, based on privacy requirements.")
    elif referrer in {"unsafe-url", "no-referrer-when-downgrade"}:
        add("Referrer-Policy", "LOW",
            f"Potentially permissive policy observed: {referrer}.",
            "Review whether a stricter policy is appropriate.")

    if "permissions-policy" not in normalized:
        add("Permissions-Policy", "INFO",
            "No Permissions-Policy header was observed.",
            "Consider explicitly disabling browser features the application does not need.")

    for header in ("server", "x-powered-by"):
        if normalized.get(header):
            add(f"Information disclosure: {header}", "LOW",
                f"The response discloses {header}: {normalized[header][:160]}",
                "Consider minimizing version/product details in response headers.")

    if not findings:
        add("Header review", "INFO", "No missing baseline headers or obvious weak header signals were identified.",
            "Manually review policy quality and application-specific requirements.")

    return findings
