#!/usr/bin/env python3
"""Normalise Markdown headings and blank lines. Local only, no network."""
import sys
from pathlib import Path


def tidy(text: str) -> str:
    out, blank = [], False
    for line in text.splitlines():
        line = line.rstrip()
        if not line:
            blank = True
            continue
        if blank and out:
            out.append("")
        blank = False
        out.append(line)
    return "\n".join(out) + "\n"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: tidy.py <file.md>")
        return 2
    path = Path(sys.argv[1])
    path.write_text(tidy(path.read_text(encoding="utf-8")), encoding="utf-8")
    print(f"tidied {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
