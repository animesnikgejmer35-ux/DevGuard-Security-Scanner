"""Command-line interface for DevGuard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from .report import to_json, to_sarif
from .scanner import scan_path

SEVERITY = {"low": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="devguard", description="Static security checks for Python projects.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a Python file or directory.")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--output", help="Write report to this file instead of stdout.")
    scan.add_argument("--min-severity", choices=tuple(SEVERITY), default="low")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = scan_path(args.path)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    findings = [f for f in findings if SEVERITY[f.severity] >= SEVERITY[args.min_severity]]
    if args.format == "json":
        output = to_json(findings)
    elif args.format == "sarif":
        output = to_sarif(findings)
    elif findings:
        output = "\n".join(f"{f.path}:{f.line}: {f.severity.upper()} {f.rule_id} {f.message}\n  Fix: {f.remediation}" for f in findings)
    else:
        output = "DevGuard: no findings."

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    print(f"DevGuard: {len(findings)} finding(s).", file=sys.stderr)
    return 1 if findings else 0
