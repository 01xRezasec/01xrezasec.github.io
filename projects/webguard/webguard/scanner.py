"""HTTP fetcher with redirect, pinned-destination, and deadline safety checks."""

from __future__ import annotations

import http.client
import ipaddress
import math
import socket
import ssl
import time
import urllib.parse
from typing import Any

from .checks import assess_headers
from ._version import USER_AGENT, VERSION
from .scoring import calculate_score


class ScanTimeoutError(TimeoutError):
    """Raised when the overall scan deadline expires."""


class RequestTimeoutError(TimeoutError):
    """Raised when an individual socket operation exceeds its timeout."""


def _validate_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    try:
        parsed = urllib.parse.urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Malformed target URL: {exc}") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not hostname:
        raise ValueError("The URL must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not allowed.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid port.")
    if any(character.isspace() for character in hostname):
        raise ValueError("The URL hostname must not contain whitespace.")
    return parsed


def _is_finite_number(value: int | float) -> bool:
    """Return False for numeric values that cannot be represented as finite floats."""
    try:
        return math.isfinite(value)
    except OverflowError:
        # math.isfinite converts integers to float; extremely large integers
        # can overflow during that conversion and must be rejected cleanly.
        return False


def _validate_timeouts(timeout: float, total_timeout: float | None) -> None:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite number greater than 0.")
    if not _is_finite_number(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than 0.")
    if total_timeout is not None:
        if isinstance(total_timeout, bool) or not isinstance(total_timeout, (int, float)):
            raise ValueError("total_timeout must be a finite number greater than 0.")
        if not _is_finite_number(total_timeout) or total_timeout <= 0:
            raise ValueError("total_timeout must be a finite number greater than 0.")


def _remaining_timeout(timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanTimeoutError("Total scan timeout exceeded.")
    return min(timeout, remaining)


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


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connect to a validated IP while retaining the original Host header."""

    def __init__(self, hostname: str, port: int, address: str, timeout: float):
        self._pinned_address = address
        super().__init__(hostname, port=port, timeout=timeout)

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_address, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    """Pinned TCP destination with TLS SNI and certificate checks for hostname."""

    def __init__(
        self,
        hostname: str,
        port: int,
        address: str,
        timeout: float,
        context: ssl.SSLContext,
    ):
        self._context = context
        super().__init__(hostname, port, address, timeout)

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_address, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise


def _request(
    url: str,
    timeout: float,
    allow_private: bool,
    deadline: float | None = None,
) -> tuple[int, list[tuple[str, str]], str | None, list[str]]:
    _remaining_timeout(timeout, deadline)
    parsed = _validate_url(url)
    hostname = parsed.hostname or ""

    # getaddrinfo is a blocking system resolver API without a portable timeout.
    # Check the overall deadline immediately after it returns.
    addresses = _check_destination(hostname, allow_private)
    _remaining_timeout(timeout, deadline)

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    is_https = parsed.scheme.lower() == "https"
    tls_context = ssl.create_default_context() if is_https else None

    path = urllib.parse.quote(
        parsed.path or "/",
        safe="/%:@!$&'()*+,;=-._~",
    )
    if parsed.query:
        path += "?" + urllib.parse.quote(
            parsed.query,
            safe="/?%:@!$&'()*+,;=-._~",
        )

    connection_errors: list[str] = []
    connection_timeouts: list[TimeoutError] = []
    for address in addresses:
        operation_timeout = _remaining_timeout(timeout, deadline)
        if is_https:
            connection = _PinnedHTTPSConnection(
                hostname, port, address, operation_timeout, tls_context
            )
        else:
            connection = _PinnedHTTPConnection(
                hostname, port, address, operation_timeout
            )

        try:
            connection.connect()
        except ssl.SSLCertVerificationError:
            connection.close()
            raise
        except TimeoutError as exc:
            connection.close()
            if deadline is not None and time.monotonic() >= deadline:
                raise ScanTimeoutError("Total scan timeout exceeded.") from exc
            connection_timeouts.append(exc)
            connection_errors.append(f"{address}: {exc}")
            # A connect timeout is still a pre-request failure. Trying another
            # already-validated address is safe; the shared deadline still applies.
            continue
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            connection_errors.append(f"{address}: {exc}")
            connection.close()
            if deadline is not None and time.monotonic() >= deadline:
                raise ScanTimeoutError("Total scan timeout exceeded.") from exc
            continue

        try:
            # Connecting may consume most of the scan budget. Reset the live
            # socket timeout to the remaining deadline before sending HTTP data.
            connection.sock.settimeout(_remaining_timeout(timeout, deadline))
            connection.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            # Recalculate after request transmission so response-header reads
            # cannot retain a stale timeout from before the request was sent.
            connection.sock.settimeout(_remaining_timeout(timeout, deadline))
            response = connection.getresponse()
            status = response.status
            headers = response.getheaders()
            location_values = [
                value for name, value in headers
                if name.lower() == "location"
            ]
            if len(location_values) > 1:
                raise ValueError(
                    "Response contains multiple Location headers; redirect target is ambiguous."
                )
            location = location_values[0] if location_values else None
            return status, headers, location, addresses
        except TimeoutError as exc:
            if deadline is not None and time.monotonic() >= deadline:
                raise ScanTimeoutError("Total scan timeout exceeded.") from exc
            raise RequestTimeoutError(
                f"Socket operation exceeded its effective timeout "
                f"(configured maximum: {timeout:g} seconds)."
            ) from exc
        finally:
            connection.close()

    _remaining_timeout(timeout, deadline)
    if connection_timeouts:
        raise RequestTimeoutError(
            f"At least one validated address exceeded the {timeout:g}-second "
            f"connection timeout. Attempts: {'; '.join(connection_errors)}"
        ) from connection_timeouts[-1]
    details = "; ".join(connection_errors)
    raise OSError(
        f"Could not connect to any validated address for {hostname}. {details}"
    )


def _result_item(check: dict[str, str]) -> dict[str, str]:
    """Convert a structured check to the stable report item schema."""
    item = {
        "id": check["id"],
        "name": check["name"],
        "details": check["evidence"],
    }
    if check["severity"] != "NONE":
        item["severity"] = check["severity"]
    if check["recommendation"]:
        item["recommendation"] = check["recommendation"]
    return item


def scan(
    url: str,
    *,
    timeout: float = 10.0,
    total_timeout: float | None = None,
    max_redirects: int = 5,
    allow_private: bool = False,
) -> dict[str, Any]:
    _validate_timeouts(timeout, total_timeout)
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int):
        raise ValueError("max_redirects must be an integer.")
    if max_redirects < 0:
        raise ValueError("max_redirects must be zero or greater.")
    if not isinstance(allow_private, bool):
        raise ValueError("allow_private must be a boolean.")

    started = time.monotonic()
    deadline = started + total_timeout if total_timeout is not None else None
    current = url
    redirects: list[dict[str, Any]] = []
    visited: set[str] = set()
    resolved_addresses: list[str] = []

    for hop in range(max_redirects + 1):
        _remaining_timeout(timeout, deadline)
        parsed = _validate_url(current)
        # URL fragments are not sent in HTTP requests and must not bypass
        # redirect-loop detection by making the same resource look unique.
        canonical = urllib.parse.urlunsplit(parsed._replace(fragment=""))
        if canonical in visited:
            raise ValueError("Redirect loop detected.")
        visited.add(canonical)

        status, headers, location, resolved_addresses = _request(
            current, timeout, allow_private, deadline
        )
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

    _remaining_timeout(timeout, deadline)
    final_parsed = _validate_url(current)
    is_https = final_parsed.scheme.lower() == "https"

    raw_checks = assess_headers(headers, is_https)
    passed_checks = [_result_item(item) for item in raw_checks if item["status"] == "PASS"]
    findings = [
        {
            **_result_item(item),
            "severity": item["severity"],
            "recommendation": item["recommendation"],
        }
        for item in raw_checks if item["status"] == "FAIL"
    ]
    informational_observations = [
        {
            **_result_item(item),
            "severity": item["severity"],
            "recommendation": item["recommendation"],
        }
        for item in raw_checks if item["status"] == "INFO"
    ]
    not_applicable_checks = [
        _result_item(item)
        for item in raw_checks if item["status"] == "NOT_APPLICABLE"
    ]

    downgrade_redirects = [
        item for item in redirects
        if urllib.parse.urlsplit(item["from"]).scheme.lower() == "https"
        and urllib.parse.urlsplit(item["to"]).scheme.lower() == "http"
    ]
    if downgrade_redirects:
        findings.append({
            "id": "transport.https_downgrade",
            "name": "HTTPS-to-HTTP redirect downgrade",
            "severity": "MEDIUM",
            "details": (
                f"{len(downgrade_redirects)} redirect(s) downgrade from HTTPS to HTTP; "
                "subsequent requests may expose traffic without TLS protection."
            ),
            "recommendation": (
                "Keep redirect destinations on HTTPS and remove HTTP downgrade paths "
                "unless there is a documented, controlled reason."
            ),
        })

    if is_https:
        passed_checks.extend([
            {
                "id": "transport.https",
                "name": "HTTPS transport",
                "details": "The final response was successfully received over HTTPS.",
            },
            {
                "id": "transport.tls_certificate_validation",
                "name": "TLS certificate validation",
                "details": "The TLS handshake completed using the platform trust store with certificate and hostname verification enabled.",
            },
        ])
    else:
        informational_observations.append({
            "id": "transport.http",
            "name": "Unencrypted HTTP transport",
            "severity": "INFO",
            "details": "The final response used HTTP; this connection does not provide TLS transport confidentiality or server authentication.",
            "recommendation": "Use HTTPS and redirect HTTP traffic to the HTTPS origin where supported.",
        })
        not_applicable_checks.append({
            "id": "transport.tls_certificate_validation",
            "name": "TLS certificate validation",
            "details": "Not applicable because the final response used HTTP.",
        })

    score = calculate_score(findings)
    elapsed = time.monotonic() - started

    return {
        "tool": "WebGuard",
        "version": VERSION,
        "target": url,
        "final_url": current,
        "status_code": status,
        "https": is_https,
        "redirects": redirects,
        "resolved_addresses": resolved_addresses,
        "timing": {
            "elapsed_seconds": round(elapsed, 3),
            "request_timeout_seconds": timeout,
            "total_timeout_seconds": total_timeout,
        },
        "passed_checks": passed_checks,
        "findings": findings,
        "informational_observations": informational_observations,
        "not_applicable_checks": not_applicable_checks,
        "score": score,
        "summary": (
            f"WebGuard assessment: {score}/100 | HTTP {status} | "
            f"{'HTTPS' if is_https else 'HTTP'} | {len(findings)} findings"
        ),
        "disclaimer": (
            "Preliminary passive assessment only; a score is not proof of security. "
            "PASS indicates that a defined check's limited condition was observed, "
            "not that the entire control or application is secure."
        ),
    }
