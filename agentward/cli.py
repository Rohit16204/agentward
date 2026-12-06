"""Command-line interface: agentward [path] [options]"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, score, scan_path
from .finding import Severity
from .scanner import ScanConfig
from . import reports


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentward",
        description="Scan an AI coding-agent workspace for insecure configuration: "
                    "prompt-injection, dangerous permissions, risky MCP servers, "
                    "insecure hooks, and leaked secrets.")
    p.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--sarif", type=Path, help="write SARIF (GitHub code scanning) to this path")
    p.add_argument("--html", type=Path, help="write a standalone HTML report to this path")
    p.add_argument("--min-severity", default="info",
                   choices=[s.name.lower() for s in Severity],
                   help="only report findings at/above this severity (default info)")
    p.add_argument("--fail-on", default="high",
                   choices=[s.name.lower() for s in Severity],
                   help="exit 1 if any finding is at/above this severity (default high)")
    p.add_argument("--disable", default="", help="comma-separated rule ids to suppress")
    p.add_argument("--exclude", default="", help="comma-separated path substrings to skip")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not os.path.exists(args.path):
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2

    cfg = ScanConfig(
        min_severity=Severity.parse(args.min_severity),
        disable=frozenset(x.strip() for x in args.disable.split(",") if x.strip()),
        exclude=tuple(x.strip() for x in args.exclude.split(",") if x.strip()),
    )
    findings = scan_path(args.path, cfg)

    if args.json:
        print(reports.to_json(findings, args.path))
    elif not (args.html or args.sarif):
        color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(reports.render_text(findings, args.path, color))

    if args.html:
        args.html.write_text(reports.to_html(findings, args.path), encoding="utf-8")
        print(f"HTML report written to {args.html}", file=sys.stderr)
    if args.sarif:
        args.sarif.write_text(json.dumps(reports.to_sarif(findings), indent=2))
        print(f"SARIF written to {args.sarif}", file=sys.stderr)

    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
