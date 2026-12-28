"""Structured security-header checks.

Results are heuristic signals, not proof of security or policy effectiveness.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

HeaderInput = Mapping[str, str] | Sequence[tuple[str, str]]

_SOURCE_LIST_DIRECTIVES = {
    "child-src", "connect-src", "default-src", "font-src", "frame-src",
    "img-src", "manifest-src", "media-src", "object-src", "prefetch-src",
    "script-src", "script-src-elem", "script-src-attr", "style-src",
    "style-src-elem", "style-src-attr", "worker-src",
}
_INLINE_KEYWORD_DIRECTIVES = {
    "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr",
}
_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}


def _normalize_headers(headers: HeaderInput) -> dict[str, list[str]]:
    """Preserve repeated field lines instead of silently overwriting them."""
    entries = headers.items() if isinstance(headers, Mapping) else headers
    normalized: dict[str, list[str]] = {}
    for name, value in entries:
        normalized.setdefault(str(name).lower(), []).append(str(value).strip())
    return normalized


def _parse_csp_policy(policy: str) -> dict[str, list[str]]:
    """Parse directive names and token lists; first duplicate directive wins.

    This is a focused structural parser, not a complete CSP grammar or
    source-expression validator.
    """
    directives: dict[str, list[str]] = {}
    for raw_directive in policy.split(";"):
        parts = raw_directive.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name not in directives:
            directives[name] = parts[1:]
    return directives


def _has_valid_frame_ancestors(policies: Sequence[str]) -> bool:
    """Return whether any enforcing policy has a non-empty frame-ancestors."""
    for policy in policies:
        directives = _parse_csp_policy(policy)
        if directives.get("frame-ancestors"):
            return True
    return False


def _csp_weak_tokens(policies: Sequence[str]) -> list[str]:
    """Find exact risky source-list keywords in relevant CSP directives."""
    found: set[str] = set()
    for policy in policies:
        for directive, sources in _parse_csp_policy(policy).items():
            if directive not in _SOURCE_LIST_DIRECTIVES:
                continue
            lowered = {source.lower() for source in sources}
            if "*" in lowered:
                found.add("*")
            if directive in _INLINE_KEYWORD_DIRECTIVES and "'unsafe-inline'" in lowered:
                found.add("'unsafe-inline'")
            if directive == "script-src" and "'unsafe-eval'" in lowered:
                found.add("'unsafe-eval'")
    return [token for token in ("'unsafe-inline'", "'unsafe-eval'", "*") if token in found]


def _has_valid_x_frame_options(values: Sequence[str]) -> bool:
    """Accept exactly one interoperable X-Frame-Options field value."""
    if len(values) != 1:
        return False
    return values[0].strip().upper() in {"DENY", "SAMEORIGIN"}


def _check(
    check_id: str,
    name: str,
    status: str,
    severity: str,
    evidence: str,
    recommendation: str = "",
) -> dict[str, str]:
    return {
        "id": check_id,
        "name": name,
        "status": status,
        "severity": severity,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def assess_headers(headers: HeaderInput, is_https: bool) -> list[dict[str, str]]:
    """Return one structured outcome for each header control examined."""
    normalized = _normalize_headers(headers)
    checks: list[dict[str, str]] = []

    csp_policies = normalized.get("content-security-policy", [])
    if not csp_policies:
        checks.append(_check(
            "header.csp", "Content-Security-Policy", "FAIL", "HIGH",
            "No enforcing Content-Security-Policy field was observed.",
            "Define a restrictive policy based on the site's actual resources; avoid unsafe-inline and unsafe-eval where possible.",
        ))
    else:
        weak_tokens = _csp_weak_tokens(csp_policies)
        if weak_tokens:
            checks.append(_check(
                "header.csp", "Content-Security-Policy", "FAIL", "MEDIUM",
                "Potentially broad/unsafe source-list keyword(s) observed: " + ", ".join(weak_tokens) + ".",
                "Review each enforcing policy and directive against application behavior; consider nonces or hashes and a report-only rollout.",
            ))
        else:
            checks.append(_check(
                "header.csp", "Content-Security-Policy", "PASS", "NONE",
                "An enforcing CSP field was observed; the selected source-list token heuristic found no flagged keyword. Policy effectiveness and full CSP syntax were not validated.",
            ))

    if is_https:
        hsts_values = normalized.get("strict-transport-security", [])
        if not hsts_values:
            checks.append(_check(
                "header.hsts", "Strict-Transport-Security", "FAIL", "MEDIUM",
                "HTTPS response did not include HSTS.",
                "After confirming HTTPS works across the domain, consider max-age and carefully evaluate includeSubDomains.",
            ))
        elif len(hsts_values) != 1:
            checks.append(_check(
                "header.hsts", "Strict-Transport-Security", "FAIL", "MEDIUM",
                "Multiple HSTS field values were observed; the effective policy may be ambiguous or invalid.",
                "Send one well-formed Strict-Transport-Security field with a positive max-age.",
            ))
        else:
            hsts = hsts_values[0]
            max_age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", hsts, re.IGNORECASE)
            if not max_age or int(max_age.group(1)) == 0:
                checks.append(_check(
                    "header.hsts", "Strict-Transport-Security", "FAIL", "MEDIUM",
                    "HSTS is present but does not contain a valid positive max-age directive.",
                    "Set a positive max-age after confirming HTTPS works across the domain; carefully evaluate includeSubDomains and preload.",
                ))
            else:
                checks.append(_check(
                    "header.hsts", "Strict-Transport-Security", "PASS", "NONE",
                    f"One HSTS field with positive max-age was observed: {hsts}. This check does not validate domain-wide deployment or preload eligibility.",
                ))
    else:
        if "strict-transport-security" in normalized:
            checks.append(_check(
                "header.hsts.http", "Strict-Transport-Security over HTTP", "INFO", "INFO",
                "HSTS was sent over HTTP and will be ignored by browsers.",
                "Serve HSTS on HTTPS responses.",
            ))
        checks.append(_check(
            "header.hsts", "Strict-Transport-Security", "NOT_APPLICABLE", "NONE",
            "HSTS is assessed on HTTPS responses; the final response used HTTP.",
        ))

    content_type_options = normalized.get("x-content-type-options", [])
    if len(content_type_options) == 1 and content_type_options[0].lower() == "nosniff":
        checks.append(_check(
            "header.x_content_type_options", "X-Content-Type-Options", "PASS", "NONE",
            "Exactly one X-Content-Type-Options: nosniff field was observed.",
        ))
    else:
        checks.append(_check(
            "header.x_content_type_options", "X-Content-Type-Options", "FAIL", "MEDIUM",
            "The response did not set exactly one X-Content-Type-Options: nosniff value.",
            "Set X-Content-Type-Options: nosniff and use correct Content-Type values.",
        ))

    xfo_values = normalized.get("x-frame-options", [])
    has_xfo = _has_valid_x_frame_options(xfo_values)
    has_frame_ancestors = _has_valid_frame_ancestors(csp_policies)
    if has_xfo:
        checks.append(_check(
            "header.clickjacking", "Clickjacking protection", "PASS", "NONE",
            f"One recognized X-Frame-Options value was observed: {xfo_values[0]}.",
        ))
    elif has_frame_ancestors:
        checks.append(_check(
            "header.clickjacking", "Clickjacking protection", "PASS", "NONE",
            "A non-empty frame-ancestors directive was structurally observed in an enforcing CSP policy; its intended allowlist was not evaluated.",
        ))
    else:
        checks.append(_check(
            "header.clickjacking", "Clickjacking protection", "FAIL", "MEDIUM",
            "No valid single X-Frame-Options value or non-empty CSP frame-ancestors directive was observed.",
            "Use CSP frame-ancestors with an explicit, application-appropriate ancestor policy; retain X-Frame-Options: DENY or SAMEORIGIN for legacy browser support.",
        ))

    referrer_values = normalized.get("referrer-policy", [])
    referrer_tokens = [
        token.strip().lower()
        for value in referrer_values
        for token in value.split(",")
        if token.strip()
    ]
    effective_referrer = next(
        (token for token in reversed(referrer_tokens) if token in _REFERRER_POLICIES),
        None,
    )
    if not referrer_values:
        checks.append(_check(
            "header.referrer_policy", "Referrer-Policy", "FAIL", "LOW",
            "No Referrer-Policy header was observed.",
            "Set a deliberate policy such as strict-origin-when-cross-origin, based on privacy requirements.",
        ))
    elif effective_referrer is None:
        checks.append(_check(
            "header.referrer_policy", "Referrer-Policy", "FAIL", "LOW",
            "No recognized Referrer-Policy token was observed.",
            "Use a recognized Referrer-Policy value and verify the resulting browser behavior.",
        ))
    elif effective_referrer in {"unsafe-url", "no-referrer-when-downgrade"}:
        checks.append(_check(
            "header.referrer_policy", "Referrer-Policy", "FAIL", "LOW",
            f"Potentially permissive effective policy observed: {effective_referrer}.",
            "Review whether a stricter policy is appropriate.",
        ))
    else:
        checks.append(_check(
            "header.referrer_policy", "Referrer-Policy", "PASS", "NONE",
            f"Recognized effective Referrer-Policy token observed: {effective_referrer}.",
        ))

    permissions_values = normalized.get("permissions-policy", [])
    if permissions_values and all(value for value in permissions_values):
        checks.append(_check(
            "header.permissions_policy", "Permissions-Policy", "PASS", "NONE",
            "A Permissions-Policy field was observed. Directive syntax and effective browser behavior were not fully validated.",
        ))
    else:
        checks.append(_check(
            "header.permissions_policy", "Permissions-Policy", "INFO", "INFO",
            "No non-empty Permissions-Policy header was observed.",
            "Consider explicitly disabling browser features the application does not need.",
        ))

    disclosed = {
        header: normalized.get(header, [])
        for header in ("server", "x-powered-by")
        if normalized.get(header)
    }
    if disclosed:
        for header, values in disclosed.items():
            value = ", ".join(values)[:160]
            checks.append(_check(
                f"header.disclosure.{header}", f"Information disclosure: {header}",
                "FAIL", "LOW",
                f"The response discloses {header}: {value}",
                "Consider minimizing version/product details in response headers where the hosting platform permits it.",
            ))
    else:
        checks.append(_check(
            "header.server_disclosure", "Server technology disclosure", "PASS", "NONE",
            "Neither Server nor X-Powered-By response headers were observed.",
        ))

    return checks
