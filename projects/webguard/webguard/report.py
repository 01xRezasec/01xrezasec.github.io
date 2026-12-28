"""Validated standalone HTML report renderer."""

from __future__ import annotations

import html
import ipaddress
import math
import urllib.parse
from collections.abc import Mapping
from typing import Any

from .scoring import calculate_score

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_FINDING_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}
_INFORMATIONAL_SEVERITIES = {"INFO"}


def _required_text(data: Mapping[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError(f"Report field '{key}' must be a string.")
    return html.escape(value, quote=True)


def _required_list(data: Mapping[str, Any], key: str) -> list:
    value = data.get(key)
    if not isinstance(value, list):
        raise ValueError(f"Report field '{key}' must be a list.")
    return value


def _required_number(data: Mapping[str, Any], key: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Report field '{key}' must be a number.")
    if not math.isfinite(value):
        raise ValueError(f"Report field '{key}' must be finite.")
    return float(value)


def _validate_absolute_http_url(value: str, field: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Report field '{field}' is not a valid URL.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError(f"Report field '{field}' must be an absolute HTTP(S) URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Report field '{field}' must not contain credentials.")
    if any(character.isspace() for character in hostname):
        raise ValueError(f"Report field '{field}' contains an invalid hostname.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"Report field '{field}' contains an invalid port.")


def _validate_check_group(
    items: list,
    section: str,
    *,
    allowed_severities: set[str] | None = None,
    recommendation_required: bool = False,
) -> None:
    seen_ids: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"{section} item at index {index} must be a mapping.")
        for key in ("id", "name", "details"):
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"{section} field '{key}' at index {index} must be a non-empty string."
                )
        check_id = item["id"]
        if check_id in seen_ids:
            raise ValueError(f"{section} contains duplicate check id '{check_id}'.")
        seen_ids.add(check_id)

        if allowed_severities is not None:
            severity = item.get("severity")
            if not isinstance(severity, str) or severity not in allowed_severities:
                raise ValueError(
                    f"{section} severity at index {index} is not valid."
                )
        if recommendation_required:
            recommendation = item.get("recommendation")
            if not isinstance(recommendation, str) or not recommendation.strip():
                raise ValueError(
                    f"{section} recommendation at index {index} must be a non-empty string."
                )


def _render_rows(
    items: list,
    section: str,
    fields: tuple[str, ...],
) -> str:
    rows: list[str] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"{section} item at index {index} must be a mapping.")
        cells: list[str] = []
        for key in fields:
            value = item.get(key)
            if not isinstance(value, str):
                raise ValueError(
                    f"{section} field '{key}' at index {index} must be a string."
                )
            cells.append(html.escape(value, quote=True))
        rows.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    if not rows:
        rows.append(
            f'<tr><td colspan="{len(fields)}">No {section.lower()} recorded.</td></tr>'
        )
    return "".join(rows)


def _render_table(title: str, headers: tuple[str, ...], rows: str) -> str:
    heading = "".join(f"<th>{html.escape(item)}</th>" for item in headers)
    return (
        f'<section class="panel"><h2>{html.escape(title)}</h2>'
        f"<table><thead><tr>{heading}</tr></thead><tbody>{rows}</tbody></table></section>"
    )


def render_html(result: dict[str, Any]) -> str:
    """Render a report after validating its structure and escaping all text."""
    if not isinstance(result, Mapping):
        raise ValueError("Report data must be a mapping.")

    score_value = result.get("score")
    if isinstance(score_value, bool) or not isinstance(score_value, int):
        raise ValueError("Report score must be an integer.")
    score = score_value
    if not 0 <= score <= 100:
        raise ValueError("Report score must be between 0 and 100.")

    status_value = result.get("status_code")
    if isinstance(status_value, bool) or not isinstance(status_value, int):
        raise ValueError("Report status_code must be an HTTP status integer.")
    status = status_value
    if not 100 <= status <= 599:
        raise ValueError("Report status_code must be an HTTP status integer.")

    timing = result.get("timing")
    if not isinstance(timing, Mapping):
        raise ValueError("Report field 'timing' must be a mapping.")
    elapsed = _required_number(timing, "elapsed_seconds")
    request_timeout = _required_number(timing, "request_timeout_seconds")
    total_timeout = timing.get("total_timeout_seconds")
    if elapsed < 0 or request_timeout <= 0:
        raise ValueError("Report timing values are outside their valid range.")
    if total_timeout is not None:
        if isinstance(total_timeout, bool) or not isinstance(total_timeout, (int, float)):
            raise ValueError("Report total_timeout_seconds must be a number or null.")
        if not math.isfinite(total_timeout) or total_timeout <= 0:
            raise ValueError("Report total_timeout_seconds must be finite and positive.")

    passed_checks = _required_list(result, "passed_checks")
    findings = _required_list(result, "findings")
    observations = _required_list(result, "informational_observations")
    not_applicable = _required_list(result, "not_applicable_checks")

    _validate_check_group(passed_checks, "Passed checks")
    _validate_check_group(
        findings, "Findings",
        allowed_severities=_FINDING_SEVERITIES,
        recommendation_required=True,
    )
    _validate_check_group(
        observations, "Informational observations",
        allowed_severities=_INFORMATIONAL_SEVERITIES,
        recommendation_required=True,
    )
    _validate_check_group(not_applicable, "Not-applicable checks")
    if score != calculate_score(findings):
        raise ValueError("Report score does not match the supplied findings.")

    passed_rows = _render_rows(passed_checks, "Passed checks", ("name", "details"))
    finding_rows = _render_rows(
        findings, "Findings", ("severity", "name", "details", "recommendation")
    )
    observation_rows = _render_rows(
        observations, "Informational observations",
        ("severity", "name", "details", "recommendation"),
    )
    not_applicable_rows = _render_rows(
        not_applicable, "Not-applicable checks", ("name", "details")
    )

    redirects = _required_list(result, "redirects")
    redirect_items = []
    for index, item in enumerate(redirects):
        if not isinstance(item, Mapping):
            raise ValueError(f"Redirect at index {index} must be a mapping.")
        redirect_status = item.get("status")
        if (
            isinstance(redirect_status, bool)
            or not isinstance(redirect_status, int)
            or redirect_status not in _REDIRECT_STATUSES
        ):
            raise ValueError(
                f"Redirect status at index {index} must be a supported redirect status."
            )
        for key in ("from", "to"):
            value = item.get(key)
            if not isinstance(value, str):
                raise ValueError(f"Redirect field '{key}' at index {index} must be a string.")
            _validate_absolute_http_url(value, f"redirect.{key}")
        redirect_items.append(
            f"<li>{redirect_status}: {html.escape(item['from'], quote=True)} "
            f"→ {html.escape(item['to'], quote=True)}</li>"
        )
    if not redirect_items:
        redirect_items.append("<li>None</li>")

    addresses = _required_list(result, "resolved_addresses")
    for address in addresses:
        if not isinstance(address, str):
            raise ValueError("Every resolved address must be a string.")
        try:
            ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("Every resolved address must be a valid IP address.") from exc

    version = _required_text(result, "version")
    summary = _required_text(result, "summary")
    target_raw = result.get("target")
    final_url_raw = result.get("final_url")
    if not isinstance(target_raw, str):
        raise ValueError("Report field 'target' must be a string.")
    if not isinstance(final_url_raw, str):
        raise ValueError("Report field 'final_url' must be a string.")
    _validate_absolute_http_url(target_raw, "target")
    _validate_absolute_http_url(final_url_raw, "final_url")
    target = html.escape(target_raw, quote=True)
    final_url = html.escape(final_url_raw, quote=True)
    disclaimer = _required_text(result, "disclaimer")
    addresses_text = html.escape(", ".join(addresses), quote=True)

    https = result.get("https")
    if not isinstance(https, bool):
        raise ValueError("Report field 'https' must be a boolean.")
    final_scheme = urllib.parse.urlsplit(final_url_raw).scheme.lower()
    if https != (final_scheme == "https"):
        raise ValueError("Report transport flag does not match final_url scheme.")
    protocol = "HTTPS" if https else "HTTP"
    total_timeout_text = (
        f"{total_timeout:.3f}s" if total_timeout is not None else "Not configured"
    )

    not_applicable_section = (
        _render_table("Not Applicable", ("Check", "Reason"), not_applicable_rows)
        if not_applicable
        else '<section class="panel"><h2>Not Applicable</h2><p>None.</p></section>'
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebGuard Report</title>
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{font:15px/1.6 system-ui,sans-serif;background:#08090b;color:#f3f4f6;margin:0;padding:clamp(12px,3vw,32px)}}
main{{width:100%;max-width:1100px;margin:0 auto}}
.panel{{background:#111318;border:1px solid #252831;border-radius:12px;padding:clamp(14px,2.2vw,20px);margin:18px 0;min-width:0}}
h1 span{{color:#e63946}}.muted{{color:#9298a5}}
table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}
th,td{{text-align:left;vertical-align:top;padding:12px;border-bottom:1px solid #252831;min-width:130px;overflow-wrap:anywhere}}
th{{color:#e63946}}code{{overflow-wrap:anywhere}}.score{{font-size:2rem;font-weight:700}}
.counts{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:16px}}
.counts div{{display:flex;flex-direction:column;justify-content:center;gap:4px;min-width:0;min-height:76px;background:#08090b;padding:14px;border:1px solid #252831;border-radius:9px;overflow-wrap:anywhere}}
.counts strong{{display:block;font-size:1.5rem;line-height:1.2}}
.meta{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:14px}}
.meta div{{display:flex;flex-direction:column;gap:4px;min-width:0;min-height:68px;padding:12px;background:#08090b;border:1px solid #252831;border-radius:9px;overflow-wrap:anywhere}}
.meta strong{{display:block;color:#9298a5;font-size:.82rem;line-height:1.4}}
@media(max-width:680px){{.counts{{grid-template-columns:repeat(2,minmax(0,1fr))}}.meta{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
@media(max-width:380px){{.counts,.meta{{grid-template-columns:minmax(0,1fr)}}}}
</style></head><body><main>
<h1><span>WebGuard</span> Security Report</h1>
<p class="muted">Generated by ScaryNet WebGuard v{version}</p>
<section class="panel"><div class="score">{score}/100</div>
<p>{summary}</p>
<div class="counts">
<div><strong>{len(passed_checks)}</strong>Passed checks</div>
<div><strong>{len(findings)}</strong>Findings</div>
<div><strong>{len(observations)}</strong>Informational</div>
<div><strong>{len(not_applicable)}</strong>Not applicable</div>
</div>
<div class="meta">
<div><strong>HTTP status</strong>{status}</div>
<div><strong>Transport</strong>{protocol}</div>
<div><strong>Elapsed</strong>{elapsed:.3f}s</div>
<div><strong>Socket timeout</strong>{request_timeout:.3f}s</div>
<div><strong>Total time budget</strong>{total_timeout_text}</div>
</div>
<p>Target: <code>{target}</code></p>
<p>Final URL: <code>{final_url}</code></p>
<p>Resolved IPs: {addresses_text}</p></section>
<section class="panel"><h2>Redirect chain</h2><ul>{"".join(redirect_items)}</ul></section>
{_render_table("Passed Checks", ("Check", "Evidence"), passed_rows)}
{_render_table("Security Findings", ("Severity", "Check", "Observation", "Recommendation"), finding_rows)}
{_render_table("Informational Observations", ("Type", "Observation", "Details", "Recommendation"), observation_rows)}
{not_applicable_section}
<p class="muted">{disclaimer}</p>
</main></body></html>"""
