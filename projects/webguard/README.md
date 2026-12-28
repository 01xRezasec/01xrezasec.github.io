# WebGuard

A lightweight, defensive HTTP/TLS configuration scanner by ScaryNet.

WebGuard performs a **passive, single-request assessment** of an explicitly supplied HTTP(S) URL. It checks transport security and common response headers, then produces terminal, JSON, or standalone HTML output.

## Features

- HTTPS and TLS certificate verification through Python's standard library.
- Security-header checks: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options / CSP frame-ancestors, Referrer-Policy, and Permissions-Policy.
- Informational disclosure checks for Server and X-Powered-By.
- Redirect-chain reporting, with destination validation.
- JSON and HTML reports; no third-party runtime dependencies.
- Unit tests for the security-header assessment logic.

## Requirements

- Python 3.10+
- No runtime dependencies.

## Run

```bash
python main.py https://example.com
python main.py https://example.com --format json --output report.json
python main.py https://example.com --format html --output report.html
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Safety and scope

Only scan systems you own or have explicit permission to assess. WebGuard makes ordinary HTTP GET requests; it does not exploit vulnerabilities, brute-force, crawl, or test authenticated areas.

By default, it blocks loopback, private, link-local, multicast, reserved, and unspecified IP destinations to reduce SSRF and accidental internal-network access. Redirect targets are checked too. For an isolated local lab that you control, use `--allow-private`; do not use that option for arbitrary URLs.

The scanner follows a small, bounded redirect chain and verifies TLS certificates using the platform trust store. A passing result is not proof that a website is secure. Findings are preliminary signals and require contextual review.

## Limitations

- Header presence is not equivalent to a correct or effective policy. CSP quality, for example, needs review of its directives and application behavior.
- HSTS is assessed only when served over HTTPS; preload eligibility is not evaluated.
- TLS protocol/cipher enumeration is outside this first version.
- No crawling, JavaScript analysis, authentication, API fuzzing, or active exploitation.

## Project

Part of the ScaryNet security research portfolio. See the [ScaryNet website](https://01xrezasec.github.io/).
