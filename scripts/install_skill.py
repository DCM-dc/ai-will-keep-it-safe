#!/usr/bin/env python3
"""Install the runtime part of this repo as a skill.

    python3 scripts/install_skill.py [TARGET_DIR]

Default TARGET_DIR: ~/.minimax/skills/ai-will-keep-it-safe
Copies SKILL.md, scripts/, data/, references/ and rules/ (no tests, no docs).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ["SKILL.md", "scripts", "data", "references", "rules"]


def main(argv) -> int:
    target = Path(argv[1]).expanduser() if len(argv) > 1 else \
        Path.home() / ".minimax" / "skills" / "ai-will-keep-it-safe"
    target.mkdir(parents=True, exist_ok=True)
    for name in RUNTIME:
        src = ROOT / name
        if not src.exists():
            continue
        dst = target / name
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(src, dst)
    print(f"installed -> {target}")
    print("verify: python3 " + str(target / "scripts" / "awks" / "__main__.py") + " --version")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
