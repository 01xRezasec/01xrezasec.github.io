"""Security-header checks. These are heuristic signals, not proof of security."""

from __future__ import annotations

from collections.abc import Mapping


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

    csp = normalized.get("content-security-policy")
    if not csp:
        add("Content-Security-Policy", "HIGH",
            "No enforcing CSP header was observed.",
            "Define a restrictive policy based on the site's actual resources; avoid unsafe-inline and unsafe-eval where possible.")
    else:
        weak_tokens = [token for token in ("'unsafe-inline'", "'unsafe-eval'", "*") if token in csp.lower()]
        severity = "MEDIUM" if weak_tokens else "INFO"
        detail = "CSP is present; directive quality was not fully evaluated."
        if weak_tokens:
            detail += " Potentially broad/unsafe token(s): " + ", ".join(weak_tokens) + "."
        add("Content-Security-Policy", severity, detail,
            "Review every directive against application behavior; consider nonces or hashes and a report-only rollout.")

    if is_https:
        hsts = normalized.get("strict-transport-security")
        if not hsts:
            add("Strict-Transport-Security", "MEDIUM",
                "HTTPS response did not include HSTS.",
                "After confirming HTTPS works across the domain, consider max-age and carefully evaluate includeSubDomains.")
        else:
            add("Strict-Transport-Security", "INFO",
                "HSTS header is present; max-age and scope require policy review.",
                "Verify max-age is appropriate and includeSubDomains/preload are used only when every affected host supports HTTPS.")
    elif "strict-transport-security" in normalized:
        add("Strict-Transport-Security", "INFO",
            "HSTS was sent over HTTP and will be ignored by browsers.",
            "Serve HSTS on HTTPS responses.")

    if normalized.get("x-content-type-options", "").lower() != "nosniff":
        add("X-Content-Type-Options", "MEDIUM",
            "The response did not set X-Content-Type-Options: nosniff.",
            "Set X-Content-Type-Options: nosniff and use correct Content-Type values.")

    if "x-frame-options" not in normalized and "frame-ancestors" not in (csp or "").lower():
        add("Clickjacking protection", "MEDIUM",
            "Neither X-Frame-Options nor CSP frame-ancestors was observed.",
            "Use CSP frame-ancestors; retain X-Frame-Options where legacy browser support is required.")
    else:
        add("Clickjacking protection", "INFO",
            "A framing control was observed; its allowed origins were not validated.",
            "Confirm the policy matches the intended embedding requirements.")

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
        add("Header review", "INFO", "No missing baseline headers were identified.",
            "Manually review policy quality and application-specific requirements.")
    return findings
