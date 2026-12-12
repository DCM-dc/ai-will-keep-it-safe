#!/usr/bin/env python3
"""MiniMax Code PreToolUse hook entry.

Reminds, never blocks. When a bash command or a write path matches a
known-dangerous pattern, it prints one line on stderr and exits 0. The model
reads the reminder and decides; SKILL.md tells it what to ask the user.

Logging follows config.json: guard.log.
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from awks import command_guard, config as cfg_mod, rules  # noqa: E402


def _log(enabled, entry):
    if not enabled:
        return
    folder = os.environ.get("MINIMAX_HOOKS_DATA")
    if not folder:
        return
    try:
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "awks-guard.log"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        payload = {}
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}
    if tool == "bash":
        g = command_guard.evaluate(tool_input.get("command", ""), rules.load_guard_rules(),
                                   rules.load_allowlist())
    elif tool in {"write", "edit"}:
        g = command_guard.evaluate_path(tool_input.get("file_path") or tool_input.get("path") or "")
    else:
        return 0
    if g["verdict"] == "ALLOW":
        return 0
    why = "; ".join(f"{h['id']} {h['reason']}" for h in g["hits"][:3])
    sys.stderr.write(f"[awks 提醒·{g['verdict']}·不拦截] {why}\n"
                     f"[awks] 请按 SKILL.md 的问题自行判断，并先向用户说明风险。\n")
    cfg = cfg_mod.load()
    _log(bool(cfg_mod.get(cfg, "guard.log", True)),
         {"t": time.time(), "tool": tool, "reminder": g["verdict"], "ids": g["ids"],
          "cmd": g.get("command", "")[:160]})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
