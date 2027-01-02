"""Standalone CLI entrypoint: python -m epistemic check <file.epi>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .parser import ParseError, parse_file
from .verifier import verify_program


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="epistemic",
        description="Verify plain-text epistemic (.epi) formal reasoning models.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_chk = sub.add_parser("check", help="Parse and formally verify an .epi file.")
    p_chk.add_argument("file", help="Path to .epi file.")
    p_chk.add_argument(
        "--search-path",
        action="append",
        default=[],
        help="Additional directory to search for imported preludes and upstream assessments.",
    )
    p_chk.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )

    args = parser.parse_args(argv)
    target = Path(args.file)
    if not target.is_file():
        print(f"ERROR: File not found: {target}", file=sys.stderr)
        return 1

    try:
        prog = parse_file(target)
    except (ParseError, OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    search_paths = [target.parent] + [Path(p) for p in args.search_path]
    report = verify_program(prog, search_paths=search_paths)
    if args.format == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(report.format_text() + "\n")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
