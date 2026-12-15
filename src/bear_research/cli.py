"""Offline command line entry point. Does not fetch or install packages."""

import argparse
import json
from pathlib import Path

from .lockfile import resolve_lockfile


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract an npm v3 lockfile instance graph offline")
    parser.add_argument("lockfile", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--include-dev", action="store_true", help="include root development edges")
    parser.add_argument("--context", type=Path, help="JSON file with documented resolution context")
    args = parser.parse_args()
    context = json.loads(args.context.read_text(encoding="utf-8")) if args.context else None
    graph = resolve_lockfile(args.lockfile.read_bytes(), include_dev=args.include_dev, resolution_context=context)
    output = json.dumps(graph, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    args.output.write_text(output, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
