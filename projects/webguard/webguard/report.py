"""Validated standalone HTML report renderer."""

from __future__ import annotations

import html
import math
from collections.abc import Mapping
from typing import Any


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


def render_html(result: dict[str, Any]) -> str:
    """Render a report after validating its structure and escaping all text."""
    if not isinstance(result, Mapping):
        raise ValueError("Report data must be a mapping.")

    score = _required_number(result, "score")
    if not score.is_integer():
        raise ValueError("Report score must be an integer.")
    if not 0 <= score <= 100:
        raise ValueError("Report score must be between 0 and 100.")

    status = _required_number(result, "status_code")
    if not status.is_integer() or not 100 <= status <= 599:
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

    findings = _required_list(result, "findings")
    rows = []
    for index, item in enumerate(findings):
        if not isinstance(item, Mapping):
            raise ValueError(f"Finding at index {index} must be a mapping.")
        cells = []
        for key in ("severity", "name", "details", "recommendation"):
            value = item.get(key)
            if not isinstance(value, str):
                raise ValueError(f"Finding field '{key}' at index {index} must be a string.")
            cells.append(html.escape(value, quote=True))
        rows.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>")
    if not rows:
        rows.append('<tr><td colspan="4">No findings were recorded.</td></tr>')

    redirects = _required_list(result, "redirects")
    redirect_items = []
    for index, item in enumerate(redirects):
        if not isinstance(item, Mapping):
            raise ValueError(f"Redirect at index {index} must be a mapping.")
        redirect_status = item.get("status")
        if isinstance(redirect_status, bool) or not isinstance(redirect_status, int):
            raise ValueError(f"Redirect status at index {index} must be an integer.")
        for key in ("from", "to"):
            if not isinstance(item.get(key), str):
                raise ValueError(f"Redirect field '{key}' at index {index} must be a string.")
        redirect_items.append(
            f"<li>{redirect_status}: {html.escape(item['from'], quote=True)} "
            f"→ {html.escape(item['to'], quote=True)}</li>"
        )
    if not redirect_items:
        redirect_items.append("<li>None</li>")

    addresses = _required_list(result, "resolved_addresses")
    if any(not isinstance(address, str) for address in addresses):
        raise ValueError("Every resolved address must be a string.")

    version = _required_text(result, "version")
    summary = _required_text(result, "summary")
    target = _required_text(result, "target")
    final_url = _required_text(result, "final_url")
    disclaimer = _required_text(result, "disclaimer")
    addresses_text = html.escape(", ".join(addresses), quote=True)
    https = result.get("https")
    if not isinstance(https, bool):
        raise ValueError("Report field 'https' must be a boolean.")
    protocol = "HTTPS" if https else "HTTP"
    total_timeout_text = (
        f"{total_timeout:.3f}s" if total_timeout is not None else "Not configured"
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebGuard Report</title>
<style>
:root{{color-scheme:dark}}
body{{font:15px/1.6 system-ui,sans-serif;background:#08090b;color:#f3f4f6;margin:0;padding:32px}}
main{{max-width:1100px;margin:auto}}.panel{{background:#111318;border:1px solid #252831;border-radius:12px;padding:20px;margin:18px 0}}
h1 span{{color:#e63946}}.muted{{color:#9298a5}}table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}
th,td{{text-align:left;vertical-align:top;padding:12px;border-bottom:1px solid #252831;min-width:130px;overflow-wrap:anywhere}}
th{{color:#e63946}}code{{overflow-wrap:anywhere}}.score{{font-size:2rem;font-weight:700}}
.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}}
.meta div{{padding:10px;background:#08090b;border-radius:8px;overflow-wrap:anywhere}}
.meta strong{{display:block;color:#9298a5;font-size:.82rem}}
</style></head><body><main>
<h1><span>WebGuard</span> Security Report</h1>
<p class="muted">Generated by ScaryNet WebGuard v{version}</p>
<section class="panel"><div class="score">{score:.0f}/100</div>
<p>{summary}</p>
<div class="meta">
<div><strong>HTTP status</strong>{int(status)}</div>
<div><strong>Transport</strong>{protocol}</div>
<div><strong>Elapsed</strong>{elapsed:.3f}s</div>
<div><strong>Socket timeout</strong>{request_timeout:.3f}s</div>
<div><strong>Total time budget</strong>{total_timeout_text}</div>
</div>
<p>Target: <code>{target}</code></p>
<p>Final URL: <code>{final_url}</code></p>
<p>Resolved IPs: {addresses_text}</p></section>
<section class="panel"><h2>Redirect chain</h2><ul>{"".join(redirect_items)}</ul></section>
<section class="panel"><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Check</th><th>Observation</th><th>Recommendation</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></section>
<p class="muted">{disclaimer}</p>
</main></body></html>"""
