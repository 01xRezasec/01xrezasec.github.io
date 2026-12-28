"""HTTP fetcher with redirect and pinned-destination safety checks."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse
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
    # Accessing .port also validates malformed and out-of-range ports.
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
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
    url: str, timeout: float, allow_private: bool
) -> tuple[int, dict[str, str], str | None, list[str]]:
    parsed = _validate_url(url)
    hostname = parsed.hostname or ""
    addresses = _check_destination(hostname, allow_private)
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    is_https = parsed.scheme.lower() == "https"
    tls_context = ssl.create_default_context() if is_https else None

    path = urllib.parse.quote(
        parsed.path or "/",
        safe="/%:@!    addresses = _check_destination(hostname, allow_private)
    address = addresses[0]
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    # Keep the original hostname for the HTTP Host header and TLS verification,
    # but connect the TCP socket only to the IP address validated above.
    if parsed.scheme.lower() == "https":
        connection = _PinnedHTTPSConnection(
            hostname, port, address, timeout, ssl.create_default_context()
        )
    else:
        connection = _PinnedHTTPConnection(hostname, port, address, timeout)

    path = urllib.parse.quote(
        parsed.path or "/",
        safe="/%:@!$&'()*+,;=-._~",
    )
    if parsed.query:
        path += "?" + urllib.parse.quote(
            parsed.query,
            safe="/?%:@!$&'()*+,;=-._~",
        )

    try:
        connection.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"},
        )
        response = connection.getresponse()
        status = response.status
        headers = {key: value for key, value in response.getheaders()}
        location = response.getheader("Location")
        return status, headers, location, addresses
    finally:
        connection.close()'()*+,;=-._~",
    )
    if parsed.query:
        path += "?" + urllib.parse.quote(
            parsed.query,
            safe="/?%:@!    addresses = _check_destination(hostname, allow_private)
    address = addresses[0]
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    # Keep the original hostname for the HTTP Host header and TLS verification,
    # but connect the TCP socket only to the IP address validated above.
    if parsed.scheme.lower() == "https":
        connection = _PinnedHTTPSConnection(
            hostname, port, address, timeout, ssl.create_default_context()
        )
    else:
        connection = _PinnedHTTPConnection(hostname, port, address, timeout)

    path = urllib.parse.quote(
        parsed.path or "/",
        safe="/%:@!$&'()*+,;=-._~",
    )
    if parsed.query:
        path += "?" + urllib.parse.quote(
            parsed.query,
            safe="/?%:@!$&'()*+,;=-._~",
        )

    try:
        connection.request(
            "GET",
            path,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"},
        )
        response = connection.getresponse()
        status = response.status
        headers = {key: value for key, value in response.getheaders()}
        location = response.getheader("Location")
        return status, headers, location, addresses
    finally:
        connection.close()'()*+,;=-._~",
        )

    connection_errors: list[str] = []
    for address in addresses:
        # Every candidate was checked before this loop. Connect explicitly so
        # fallback happens only on TCP/TLS connection failure, never after the
        # HTTP request has been sent.
        if is_https:
            connection = _PinnedHTTPSConnection(
                hostname, port, address, timeout, tls_context
            )
        else:
            connection = _PinnedHTTPConnection(hostname, port, address, timeout)

        try:
            connection.connect()
        except ssl.SSLCertVerificationError:
            connection.close()
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            connection_errors.append(f"{address}: {exc}")
            connection.close()
            continue

        try:
            connection.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            status = response.status
            headers = {key: value for key, value in response.getheaders()}
            location = response.getheader("Location")
            return status, headers, location, addresses
        finally:
            connection.close()

    details = "; ".join(connection_errors)
    raise OSError(
        f"Could not connect to any validated address for {hostname}. {details}"
    )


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
    resolved_addresses: list[str] = []

    for hop in range(max_redirects + 1):
        parsed = _validate_url(current)
        canonical = urllib.parse.urlunsplit(parsed)
        if canonical in visited:
            raise ValueError("Redirect loop detected.")
        visited.add(canonical)

        status, headers, location, resolved_addresses = _request(
            current, timeout, allow_private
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
        "resolved_addresses": resolved_addresses,
        "findings": findings,
        "score": score,
        "summary": f"WebGuard assessment: {score}/100 | HTTP {status} | {'HTTPS' if final_parsed.scheme == 'https' else 'HTTP'} | {len(findings)} observations",
        "disclaimer": "Preliminary passive assessment only; a score is not proof that a website is secure.",
    }
