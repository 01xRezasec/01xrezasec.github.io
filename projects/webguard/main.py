#!/usr/bin/env python3
"""WebGuard command-line entry point."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from webguard._version import VERSION
from webguard.report import render_html
from webguard.scanner import RequestTimeoutError, ScanTimeoutError, scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webguard",
        description="Passive HTTP/TLS security-header assessment for authorized targets.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}",
        help="Show the WebGuard version and exit",
    )
    parser.add_argument("url", help="Target URL (http:// or https://)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Maximum socket-operation timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=30.0,
        help="Overall scan time budget in seconds (default: 30)",
    )
    parser.add_argument(
        "--max-redirects", type=int, default=5,
        help="Maximum redirects to follow (default: 5)",
    )
    parser.add_argument(
        "--format", choices=("text", "json", "html"), default="text",
        help="Output format",
    )
    parser.add_argument("--output", help="Write report to this file instead of stdout")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/local IP targets; use only for an isolated lab you control",
    )
    return parser


def _render_text(result: dict) -> str:
    lines = [result["summary"], "", "PASSED CHECKS"]
    if result["passed_checks"]:
        lines.extend(
            f"[PASS] {item['name']}: {item['details']}"
            for item in result["passed_checks"]
        )
    else:
        lines.append("No passed checks recorded.")

    lines.extend(["", "SECURITY FINDINGS"])
    if result["findings"]:
        lines.extend(
            f"[{item['severity']}] {item['name']}: {item['details']}"
            for item in result["findings"]
        )
    else:
        lines.append("No findings recorded.")

    lines.extend(["", "INFORMATIONAL OBSERVATIONS"])
    if result["informational_observations"]:
        lines.extend(
            f"[INFO] {item['name']}: {item['details']}"
            for item in result["informational_observations"]
        )
    else:
        lines.append("None.")

    lines.extend(["", "NOT APPLICABLE"])
    if result["not_applicable_checks"]:
        lines.extend(
            f"[N/A] {item['name']}: {item['details']}"
            for item in result["not_applicable_checks"]
        )
    else:
        lines.append("None.")

    timing = result["timing"]
    total_budget = (
        f"{timing['total_timeout_seconds']:.1f}s"
        if timing["total_timeout_seconds"] is not None
        else "not configured"
    )
    lines.extend([
        "",
        (
            f"Elapsed: {timing['elapsed_seconds']:.3f}s | "
            f"Per-operation timeout: {timing['request_timeout_seconds']:.1f}s | "
            f"Total budget: {total_budget}"
        ),
        "",
        result["disclaimer"],
    ])
    return "\n".join(lines) + "\n"


def main() -> int:
    args = build_parser().parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 60:
        print(
            "Error: --timeout must be finite, greater than 0, and no more than 60 seconds.",
            file=sys.stderr,
        )
        return 2
    if (
        not math.isfinite(args.total_timeout)
        or args.total_timeout <= 0
        or args.total_timeout > 300
    ):
        print(
            "Error: --total-timeout must be finite, greater than 0, and no more than 300 seconds.",
            file=sys.stderr,
        )
        return 2
    if args.max_redirects < 0 or args.max_redirects > 10:
        print("Error: --max-redirects must be between 0 and 10.", file=sys.stderr)
        return 2

    try:
        result = scan(
            args.url,
            timeout=args.timeout,
            total_timeout=args.total_timeout,
            max_redirects=args.max_redirects,
            allow_private=args.allow_private,
        )
    except ScanTimeoutError as exc:
        print(f"WebGuard total scan timeout: {exc}", file=sys.stderr)
        return 2
    except RequestTimeoutError as exc:
        print(f"WebGuard request timeout: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"WebGuard error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.format == "html":
        output = render_html(result)
    else:
        output = _render_text(result)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
