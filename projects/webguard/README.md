# WebGuard

A defensive HTTP/TLS configuration scanner by ScaryNet.

The engineering branch currently targets **WebGuard 0.3.0**. It is not a stable release until the full regression suite and manual verification have passed.

WebGuard performs a **passive assessment** of an explicitly supplied HTTP(S) URL. It inspects response security headers and transport behavior, follows a bounded redirect chain, and produces terminal, JSON, or standalone HTML output.

## Security and transport behavior

- Uses Python's standard-library HTTP and TLS clients; no third-party runtime dependencies.
- Verifies TLS certificates against the platform trust store and preserves hostname verification/SNI.
- Resolves destinations, rejects non-public IP addresses by default, and pins each connection to an address that passed validation.
- Revalidates every redirect destination; connection fallback is limited to validated addresses and happens before an HTTP request is sent.
- Sends ordinary GET requests only. It does not crawl, exploit, brute-force, or attempt authentication.

## Assessment coverage

Each completed assessment check has a stable identifier and an explicit outcome:

- `PASS`: the defined, limited condition for that check was observed.
- `FAIL`: the check detected a missing or weak signal; a severity and remediation recommendation are provided.
- `INFO`: an informational observation was recorded and does not reduce the score.
- `NOT_APPLICABLE`: the check does not apply to the final response context.

The result is separated into `passed_checks`, `findings`, `informational_observations`, and `not_applicable_checks`. JSON contains all four groups. The terminal and HTML reports render the same groups.

Header coverage:

- All received enforcing Content-Security-Policy field lines, parsed independently for selected source-list keyword indicators. Empty fields, fields containing no recognized enforcing directive, and reporting-only policies using report-uri/report-to do not count as a successful policy observation. The heuristic accounts for nonce/hash sources when interpreting 'unsafe-inline' in script/style element directives, but does not implement the complete CSP grammar.
- Strict-Transport-Security on HTTPS responses only.
- X-Content-Type-Options.
- Clickjacking protection through recognized X-Frame-Options values (DENY or SAMEORIGIN) or a structurally present, non-empty CSP frame-ancestors directive.
- Referrer-Policy and Permissions-Policy.
- Informational disclosure through Server and X-Powered-By.

Transport outcomes:

- A completed HTTPS request records HTTPS transport and successful TLS certificate/hostname verification as passed checks. These outcomes mean the handshake and validation completed using the platform trust store; they do not represent a full TLS configuration audit.
- An HTTP response is recorded as an informational observation because the connection does not provide TLS transport confidentiality or server authentication.
- TLS certificate validation is marked not applicable for an HTTP final response.

Repeated response header fields are preserved for assessment. Multiple enforcing CSP policies are analyzed independently because browsers enforce each policy; duplicate directives inside one policy use the first occurrence. Unknown directive names are ignored for the purpose of deciding whether a meaningful directive was observed. The focused CSP parser recognizes selected source-list tokens, but it is not a complete CSP grammar or source-expression validator. A CSP pass means only that at least one recognized enforcing directive (not merely report-uri or report-to) was observed and the selected token heuristic did not identify its limited indicators. It does not prove that the policy is restrictive or effective.

The selected 'unsafe-inline' heuristic does not flag script/style element directives when a nonce or supported hash source is also present in that same directive, because browsers ignore 'unsafe-inline' in that context. Attribute directives are treated separately. This remains a focused heuristic, not a full browser-equivalent CSP evaluator.

A Permissions-Policy pass means the header was observed; directive syntax and effective browser behavior are not fully validated. A clickjacking pass means a recognized X-Frame-Options value or a non-empty frame-ancestors directive was structurally observed; the suitability of the ancestor allowlist is not evaluated. HSTS pass confirms one observed field with exactly one positive max-age directive and no duplicate or malformed includeSubDomains/preload flags. Unknown extension directives are not interpreted. The check does not validate domain-wide deployment or preload eligibility.

Findings are signals for analyst review, not proof of exploitability or security. A PASS is not a claim that the entire control or application is secure.

## Score

The score calculation is implemented independently in webguard/scoring.py. It starts at 100 and subtracts 15 for each HIGH finding, 8 for each MEDIUM finding, and 3 for each LOW finding; INFO findings do not reduce it. The result is floored at zero. Unknown severities are rejected instead of silently receiving a zero deduction. Passed checks and not-applicable checks do not change the score. This is a simple prioritization heuristic, not a probability, compliance rating, or guarantee of security.

An HTTPS-to-HTTP redirect downgrade is recorded as a MEDIUM finding. WebGuard still follows the redirect so the final destination can be assessed, but the downgrade is made explicit in the report.

## Time budgets and timeout errors

WebGuard provides two independent limits:

- `--timeout`: maximum socket-operation timeout, including TCP connection/TLS establishment and response-header reads (default: 10 seconds; CLI range: greater than 0 and at most 60 seconds).
- `--total-timeout`: overall monotonic time budget shared across address attempts and redirect hops (default: 30 seconds; CLI range: greater than 0 and at most 300 seconds).

The CLI rejects non-finite values, zero, negative values, and values above these maximums. The Python scan API validates that timeout values are finite and positive; the CLI additionally enforces the upper bounds.

Timeout failures are classified separately:

- `RequestTimeoutError`: a socket operation exceeds its per-operation timeout while the overall scan budget remains.
- `ScanTimeoutError`: the overall scan deadline expires. This takes precedence when both limits expire at effectively the same time.

Before an HTTP request is sent, a connection timeout may be followed by an attempt to another already-validated IP address. The same overall deadline applies to every attempt. Once the HTTP request is sent, WebGuard does not retry another address, avoiding duplicate or ambiguous request execution.

Example:

```bash
python main.py https://example.com --timeout 5 --total-timeout 15
```

The overall deadline is checked before and after DNS resolution. Python's portable `socket.getaddrinfo()` API is a blocking system resolver call and does not expose a reliable per-call timeout; consequently, the deadline cannot forcibly interrupt a resolver that stalls. If DNS returns after the budget expires, WebGuard aborts before opening a network connection. This limitation is explicit rather than presenting the deadline as a hard wall-clock guarantee over the operating-system resolver.

A completed scan includes elapsed time and configured budgets in JSON output and the terminal summary. The HTML report displays the HTTP status, transport, timing budgets, redirect chain, resolved addresses, passed checks, findings, informational observations, not-applicable checks, and heuristic score.

## Requirements

- Python 3.10+
- No runtime dependencies.

## Run

```bash
python main.py --version
python main.py https://example.com
python main.py https://example.com --format json --output report.json
python main.py https://example.com --format html --output report.html
python main.py https://example.com --timeout 5 --total-timeout 15
```

CLI argument limits:

| Option | Accepted range | Default |
|---|---:|---:|
| `--timeout` | Greater than 0 and at most 60 seconds | 10 seconds |
| `--total-timeout` | Greater than 0 and at most 300 seconds | 30 seconds |
| `--max-redirects` | 0 to 10 | 5 |

All timeout values must be finite. Values outside these ranges are rejected by the CLI before a scan starts.

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Authorized use and destination safety

Only scan systems you own or have explicit permission to assess. By default, WebGuard blocks loopback, private, link-local, multicast, reserved, and unspecified IP destinations to reduce SSRF and accidental internal-network access. Redirect targets are checked too.

For an isolated local lab that you control, use `--allow-private`. Never use that option for arbitrary URLs.

## Known scope limits

- No DNS hard-cancellation; see Time budgets.
- The scanner detects HTTPS-to-HTTP redirect downgrades but does not block them automatically.
- The score is a prioritization heuristic and is not calibrated against real-world compromise outcomes.
- No crawling, JavaScript analysis, authenticated testing, API fuzzing, or active exploitation.
- TLS protocol/cipher enumeration is outside the current scope.
- CSP effectiveness, HSTS deployment quality, and application-specific policy behavior require contextual review.

## Project

Part of the ScaryNet security research portfolio. See the [ScaryNet website](https://01xrezasec.github.io/).
