"""Structured security-header checks.

Results are heuristic signals, not proof of security or policy effectiveness.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

HeaderInput = Mapping[str, str] | Sequence[tuple[str, str]]

_KNOWN_CSP_DIRECTIVES = {
    "base-uri", "block-all-mixed-content", "child-src", "connect-src",
    "default-src", "fenced-frame-src", "font-src", "form-action",
    "frame-ancestors", "frame-src", "img-src", "manifest-src", "media-src",
    "navigate-to", "object-src", "plugin-types", "prefetch-src", "referrer",
    "report-to", "report-uri", "require-sri-for", "require-trusted-types-for",
    "sandbox", "script-src", "script-src-attr", "script-src-elem", "style-src",
    "style-src-attr", "style-src-elem", "trusted-types",
    "upgrade-insecure-requests", "webrtc", "worker-src",
}
# Reporting directives do not enforce restrictions on the protected resource.
_ENFORCING_CSP_DIRECTIVES = _KNOWN_CSP_DIRECTIVES - {"report-to", "report-uri"}
_SOURCE_LIST_DIRECTIVES = {
    "base-uri", "child-src", "connect-src", "default-src", "font-src",
    "form-action", "frame-ancestors", "frame-src", "img-src", "manifest-src",
    "media-src", "navigate-to", "object-src", "prefetch-src", "script-src",
    "script-src-elem", "script-src-attr", "style-src", "style-src-elem",
    "style-src-attr", "worker-src",
}
_NONCE_HASH_DIRECTIVES = {
    "script-src", "script-src-elem", "style-src", "style-src-elem",
}
_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}
_CSP_DIRECTIVE_NAME = re.compile(r"^[a-z][a-z0-9-]*$", re.IGNORECASE)
_HSTS_DIRECTIVE = re.compile(
    r"^\s*([!#$%&'*+.^_|~0-9A-Za-z-]+)\s*(?:=\s*(.*?)\s*)?$"
)


def _normalize_headers(headers: HeaderInput) -> dict[str, list[str]]:
    """Preserve repeated field lines instead of silently overwriting them."""
    entries = headers.items() if isinstance(headers, Mapping) else headers
    normalized: dict[str, list[str]] = {}
    for name, value in entries:
        normalized.setdefault(str(name).lower(), []).append(str(value).strip())
    return normalized


def _parse_csp_policy(policy: str) -> dict[str, list[str]]:
    """Parse directive names and token lists; the first duplicate wins.

    This is a focused structural parser, not a complete CSP grammar or
    source-expression validator.
    """
    directives: dict[str, list[str]] = {}
    for raw_directive in policy.split(";"):
        parts = raw_directive.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if (
            not _CSP_DIRECTIVE_NAME.fullmatch(name)
            or name not in _KNOWN_CSP_DIRECTIVES
        ):
            continue
        if name not in directives:
            directives[name] = parts[1:]
    return directives


def _has_structural_csp_policy(policies: Sequence[str]) -> bool:
    """Return whether at least one field contains a syntactically named directive."""
    return any(
        _ENFORCING_CSP_DIRECTIVES.intersection(_parse_csp_policy(policy))
        for policy in policies
    )


def _has_nonempty_frame_ancestors(policies: Sequence[str]) -> bool:
    """Detect a non-empty frame-ancestors source list, without claiming full validation."""
    for policy in policies:
        directives = _parse_csp_policy(policy)
        if directives.get("frame-ancestors"):
            return True
    return False


def _csp_weak_tokens(policies: Sequence[str]) -> list[str]:
    """Find selected risky source-list keywords using CSP fallback chains."""
    found: set[str] = set()
    for policy in policies:
        directives = _parse_csp_policy(policy)

        for directive in _SOURCE_LIST_DIRECTIVES:
            if "*" in {source.lower() for source in directives.get(directive, [])}:
                found.add("*")

        inline_fallbacks = (
            ("script-src-elem", "script-src", "default-src"),
            ("script-src-attr", "script-src", "default-src"),
            ("style-src-elem", "style-src", "default-src"),
            ("style-src-attr", "style-src", "default-src"),
        )
        for fallback_chain in inline_fallbacks:
            selected = next(
                (name for name in fallback_chain if name in directives),
                None,
            )
            if selected is None:
                continue
            sources = {source.lower() for source in directives[selected]}
            if "'unsafe-inline'" not in sources:
                continue
            has_nonce_or_hash = (
                selected in _NONCE_HASH_DIRECTIVES
                and any(
                    source.startswith("'nonce-")
                    or re.fullmatch(r"'sha(?:256|384|512)-[^']+'", source)
                    for source in sources
                )
            )
            if not has_nonce_or_hash:
                found.add("'unsafe-inline'")

        script_policy = next(
            (name for name in ("script-src", "default-src") if name in directives),
            None,
        )
        if script_policy and "'unsafe-eval'" in {
            source.lower() for source in directives[script_policy]
        }:
            found.add("'unsafe-eval'")

    return [
        token for token in ("'unsafe-inline'", "'unsafe-eval'", "*")
        if token in found
    ]

def _has_valid_x_frame_options(values: Sequence[str]) -> bool:
    """Accept exactly one interoperable X-Frame-Options field value."""
    if len(values) != 1:
        return False
    return values[0].strip().upper() in {"DENY", "SAMEORIGIN"}


def _parse_hsts(value: str) -> tuple[bool, str]:
    """Validate the HSTS directives relevant to browser policy processing."""
    directives: dict[str, list[str | None]] = {}
    for raw_directive in value.split(";"):
        if not raw_directive.strip():
            continue
        match = _HSTS_DIRECTIVE.fullmatch(raw_directive)
        if not match:
            return False, "HSTS contains a malformed directive."
        name = match.group(1).lower()
        directive_value = match.group(2)
        directives.setdefault(name, []).append(
            directive_value.strip() if directive_value is not None else None
        )

    max_age_values = directives.get("max-age", [])
    if len(max_age_values) != 1:
        return False, "HSTS must contain exactly one max-age directive."
    max_age_value = max_age_values[0]
    if max_age_value is None or not re.fullmatch(r"\d+", max_age_value):
        return False, "HSTS max-age must be a non-negative decimal integer."
    try:
        max_age = int(max_age_value)
    except ValueError:
        return False, "HSTS max-age is outside the supported integer range."
    if max_age <= 0:
        return False, "HSTS max-age must be greater than zero."

    for flag in ("includesubdomains", "preload"):
        values = directives.get(flag, [])
        if len(values) > 1:
            return False, f"HSTS contains a duplicate {flag} directive."
        if values and values[0] is not None:
            return False, f"HSTS {flag} must not have a value."

    return True, f"One HSTS field with positive max-age={max_age} was observed."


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
    elif not _has_structural_csp_policy(csp_policies):
        checks.append(_check(
            "header.csp", "Content-Security-Policy", "FAIL", "HIGH",
            "CSP field(s) were present, but no non-empty enforcing directive was observed.",
            "Provide at least one valid enforcing CSP directive and verify the policy against application behavior.",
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
                "At least one recognized enforcing CSP directive was observed; reporting directives alone do not qualify. The selected source-list token heuristic found no flagged keyword. Policy effectiveness and full CSP syntax were not validated.",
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
            valid_hsts, hsts_evidence = _parse_hsts(hsts_values[0])
            if valid_hsts:
                checks.append(_check(
                    "header.hsts", "Strict-Transport-Security", "PASS", "NONE",
                    hsts_evidence + " Domain-wide deployment and preload eligibility were not validated.",
                ))
            else:
                checks.append(_check(
                    "header.hsts", "Strict-Transport-Security", "FAIL", "MEDIUM",
                    hsts_evidence,
                    "Send one well-formed HSTS field with exactly one positive max-age directive; use includeSubDomains and preload only after reviewing their impact.",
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
    has_frame_ancestors = _has_nonempty_frame_ancestors(csp_policies)
    if has_xfo:
        checks.append(_check(
            "header.clickjacking", "Clickjacking protection", "PASS", "NONE",
            f"One recognized X-Frame-Options value was observed: {xfo_values[0]}.",
        ))
    elif has_frame_ancestors:
        checks.append(_check(
            "header.clickjacking", "Clickjacking protection", "PASS", "NONE",
            "A non-empty frame-ancestors directive was structurally observed in an enforcing CSP policy; source-expression validity and the intended allowlist were not evaluated.",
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
