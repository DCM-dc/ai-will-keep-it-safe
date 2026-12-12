#!/usr/bin/env python3
"""Install the runtime part of this repo as a skill.

    python3 scripts/install_skill.py [TARGET_DIR]

Default TARGET_DIR: ~/.minimax/skills/ai-will-keep-it-safe
Copies SKILL.md, VERSION.json, config.json, scripts/, data/, references/ and
rules/ (no tests, no docs) and records the source in install.json.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ["SKILL.md", "VERSION.json", "config.json", "scripts", "data", "references", "rules"]


def _source_commit() -> str | None:
    if (ROOT / ".git").exists() and shutil.which("git"):
        try:
            out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                 capture_output=True, text=True, timeout=10)
            if out.returncode == 0:
                return out.stdout.strip()
        except (subprocess.SubprocessError, OSError):
            pass
    return None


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
        elif name == "config.json" and dst.exists():
            continue  # 保留用户已改过的配置
        else:
            shutil.copy2(src, dst)
    try:
        cfg = json.loads((target / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cfg = {}
    (target / "install.json").write_text(json.dumps({
        "repo": cfg.get("update", {}).get("repo"),
        "branch": cfg.get("update", {}).get("branch", "main"),
        "commit": _source_commit(),
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "method": "copy",
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"installed -> {target}")
    print("verify: python3 " + str(target / "scripts" / "awks" / "__main__.py") + " --version")
    print("config:  python3 " + str(target / "scripts" / "awks" / "__main__.py") + " config show")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
