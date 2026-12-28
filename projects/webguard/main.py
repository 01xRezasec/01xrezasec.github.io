#!/usr/bin/env python3
"""WebGuard command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from webguard.report import render_html
from webguard.scanner import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webguard",
        description="Passive HTTP/TLS security-header assessment for authorized targets.",
    )
    parser.add_argument("url", help="Target URL (http:// or https://)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--max-redirects", type=int, default=5, help="Maximum redirects to follow (default: 5)")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text", help="Output format")
    parser.add_argument("--output", help="Write report to this file instead of stdout")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/local IP targets; use only for an isolated lab you control",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.timeout <= 0 or args.timeout > 60:
        print("Error: --timeout must be greater than 0 and no more than 60 seconds.", file=sys.stderr)
        return 2
    if args.max_redirects < 0 or args.max_redirects > 10:
        print("Error: --max-redirects must be between 0 and 10.", file=sys.stderr)
        return 2

    try:
        result = scan(
            args.url,
            timeout=args.timeout,
            max_redirects=args.max_redirects,
            allow_private=args.allow_private,
        )
    except (ValueError, OSError) as exc:
        print(f"WebGuard error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps(result, indent=2, ensure_ascii=False)
    elif args.format == "html":
        output = render_html(result)
    else:
        output = result["summary"] + "\n\n"
        output += "\n".join(
            f"[{item['severity']}] {item['name']}: {item['details']}"
            for item in result["findings"]
        )
        output += "\n"

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
