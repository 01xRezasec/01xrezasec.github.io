"""HTTP fetcher with redirect and destination safety checks."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .checks import assess_headers


USER_AGENT = "WebGuard/0.1 (+https://01xrezasec.github.io/)"


def _validate_url(url: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ValueError("The URL must include a hostname.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")
    if parsed.port and not (1 <= parsed.port <= 65535):
        raise ValueError("Invalid port.")
    return parsed


def _check_destination(hostname: str, allow_private: bool) -> list[str]:
    try:
        records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"Could not resolve host {hostname}: {exc}") from exc

    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise OSError(f"No IP addresses resolved for {hostname}.")
    if not allow_private:
        for address in addresses:
            ip = ipaddress.ip_address(address.split("%")[0])
            if not ip.is_global:
                raise ValueError(
                    f"Target resolves to a non-public address ({ip}). "
                    "Use --allow-private only for a trusted local lab."
                )
    return addresses


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    # An explicit empty ProxyHandler prevents urllib from importing proxy
    # settings from HTTP_PROXY / HTTPS_PROXY environment variables.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        _NoRedirect(),
    )


def _request(url: str, timeout: float, allow_private: bool) -> tuple[int, dict[str, str], str | None]:
    parsed = _validate_url(url)
    _check_destination(parsed.hostname or "", allow_private)

    context = ssl.create_default_context()
    opener = _build_opener(context)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        method="GET",
    )
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # HTTPError is also a response for status codes such as 404/500.
        response = exc

    with response:
        status = response.getcode()
        headers = {key: value for key, value in response.headers.items()}
        location = response.headers.get("Location")
        return status, headers, location


def scan(
    url: str,
    *,
    timeout: float = 10.0,
    max_redirects: int = 5,
    allow_private: bool = False,
) -> dict[str, Any]:
    current = url
    redirects: list[dict[str, Any]] = []
    visited: set[str] = set()

    for hop in range(max_redirects + 1):
        parsed = _validate_url(current)
        canonical = urllib.parse.urlunsplit(parsed)
        if canonical in visited:
            raise ValueError("Redirect loop detected.")
        visited.add(canonical)

        status, headers, location = _request(current, timeout, allow_private)
        if status in {301, 302, 303, 307, 308} and location:
            if hop >= max_redirects:
                raise ValueError("Maximum redirect count reached.")
            destination = urllib.parse.urljoin(current, location)
            _validate_url(destination)
            redirects.append({"status": status, "from": current, "to": destination})
            current = destination
            continue
        break
    else:
        raise ValueError("Unable to complete request.")

    final_parsed = _validate_url(current)
    findings = assess_headers(headers, final_parsed.scheme.lower() == "https")
    score_weights = {"HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
    deductions = sum(score_weights.get(item["severity"], 0) for item in findings)
    score = max(0, 100 - deductions)

    return {
        "tool": "WebGuard",
        "version": "0.1.0",
        "target": url,
        "final_url": current,
        "status_code": status,
        "https": final_parsed.scheme.lower() == "https",
        "redirects": redirects,
        "resolved_addresses": _check_destination(final_parsed.hostname or "", allow_private),
        "findings": findings,
        "score": score,
        "summary": f"WebGuard assessment: {score}/100 | HTTP {status} | {'HTTPS' if final_parsed.scheme == 'https' else 'HTTP'} | {len(findings)} observations",
        "disclaimer": "Preliminary passive assessment only; a score is not proof that a website is secure.",
    }
