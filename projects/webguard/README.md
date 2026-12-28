# WebGuard

A lightweight, defensive HTTP/TLS configuration scanner by ScaryNet.

WebGuard performs a **passive assessment** of an explicitly supplied HTTP(S) URL. It inspects response security headers and transport behavior, follows a bounded redirect chain, and produces terminal, JSON, or standalone HTML output.

## Security and transport behavior

- Uses Python's standard-library HTTP and TLS clients; no third-party runtime dependencies.
- Verifies TLS certificates against the platform trust store and preserves hostname verification/SNI.
- Resolves destinations, rejects non-public IP addresses by default, and pins each connection to an address that passed validation.
- Revalidates every redirect destination; connection fallback is limited to validated addresses and happens before an HTTP request is sent.
- Sends ordinary GET requests only. It does not crawl, exploit, brute-force, or attempt authentication.

## Assessment coverage

- All received enforcing Content-Security-Policy field lines, parsed independently for selected source-list keyword indicators.
- Strict-Transport-Security (HTTPS responses only).
- X-Content-Type-Options.
- Clickjacking protection through recognized X-Frame-Options values (DENY or SAMEORIGIN) or a structurally present, non-empty CSP frame-ancestors directive. This is a presence check, not a full CSP policy validator.
- Referrer-Policy and Permissions-Policy.
- Informational disclosure through Server and X-Powered-By.
- Redirect-chain and final-response metadata.

Repeated response header fields are preserved for assessment. Multiple enforcing CSP policies are analyzed independently because browsers enforce each policy; duplicate directives inside one policy use the first occurrence. The focused CSP parser recognizes exact source-list tokens in relevant directives, but it is not a complete CSP grammar or source-expression validator. It does not prove that a policy is restrictive or effective. Header presence is not equivalent to a correct or effective policy. Findings are signals for analyst review, not proof of exploitability or security.

## Time budgets and timeout errors

WebGuard provides two independent limits:

- `--timeout`: maximum socket-operation timeout, including TCP connection/TLS establishment and response-header reads (default: 10 seconds).
- `--total-timeout`: overall monotonic time budget shared across address attempts and redirect hops (default: 30 seconds).

Timeout failures are classified separately:

- `RequestTimeoutError`: a socket operation exceeds its per-operation timeout while the overall scan budget remains.
- `ScanTimeoutError`: the overall scan deadline expires. This takes precedence when both limits expire at effectively the same time.

Before an HTTP request is sent, a connection timeout may be followed by an attempt to another already-validated IP address. The same overall deadline applies to every attempt. Once the HTTP request is sent, WebGuard does not retry another address, avoiding duplicate or ambiguous request execution.

Example:

```bash
python main.py https://example.com --timeout 5 --total-timeout 15
```

The overall deadline is checked before and after DNS resolution. Python's portable `socket.getaddrinfo()` API is a blocking system resolver call and does not expose a reliable per-call timeout; consequently, the deadline cannot forcibly interrupt a resolver that stalls. If DNS returns after the budget expires, WebGuard aborts before opening a network connection. This limitation is explicit rather than presenting the deadline as a hard wall-clock guarantee over the operating-system resolver.

A completed scan includes elapsed time and configured budgets in JSON output and the terminal summary. The HTML report displays the HTTP status, transport, timing budgets, redirect chain, resolved addresses, findings, and the heuristic score.

The score starts at 100 and subtracts 15 for each HIGH finding, 8 for each MEDIUM finding, and 3 for each LOW finding; INFO findings do not reduce it. The result is floored at zero. This is a simple prioritization heuristic, not a probability, compliance rating, or guarantee of security.

## Requirements

- Python 3.10+
- No runtime dependencies.

## Run

```bash
python main.py https://example.com
python main.py https://example.com --format json --output report.json
python main.py https://example.com --format html --output report.html
python main.py https://example.com --timeout 5 --total-timeout 15
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Authorized use and destination safety

Only scan systems you own or have explicit permission to assess. By default, WebGuard blocks loopback, private, link-local, multicast, reserved, and unspecified IP destinations to reduce SSRF and accidental internal-network access. Redirect targets are checked too.

For an isolated local lab that you control, use `--allow-private`. Never use that option for arbitrary URLs.

## Known scope limits

- No DNS hard-cancellation; see Time budgets.
- No crawling, JavaScript analysis, authenticated testing, API fuzzing, or active exploitation.
- TLS protocol/cipher enumeration is outside the current scope.
- CSP effectiveness, HSTS deployment quality, and application-specific policy behavior require contextual review.

## Project

Part of the ScaryNet security research portfolio. See the [ScaryNet website](https://01xrezasec.github.io/).
