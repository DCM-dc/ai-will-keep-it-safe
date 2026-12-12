#!/usr/bin/env python3
"""MiniMax Code PreToolUse hook entry.

Reads the hook JSON on stdin, guards bash commands and writes to sensitive
paths, prints a short reason on stderr and exits 2 to block (0 to allow).

Policy (optional): $AWKS_POLICY or ./.awks/policy.json
  {"ask": "block" | "warn", "log": true}
Default: ask -> block (the agent must ask the user first).
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from awks import command_guard, signatures  # noqa: E402


def _policy():
    path = os.environ.get("AWKS_POLICY") or os.path.join(os.getcwd(), ".awks", "policy.json")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _log(policy, entry):
    if not policy.get("log", True):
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
        g = command_guard.evaluate(tool_input.get("command", ""), signatures.load_guard_rules(),
                                   signatures.load_allowlist())
    elif tool in {"write", "edit"}:
        g = command_guard.evaluate_path(tool_input.get("file_path") or tool_input.get("path") or "")
    else:
        return 0
    if g["verdict"] == "ALLOW":
        return 0
    policy = _policy()
    if g["verdict"] == "ASK" and policy.get("ask") == "warn":
        sys.stderr.write("[awks] 需确认（策略为仅警告）：" + "; ".join(h["reason"] for h in g["hits"][:3]) + "\n")
        _log(policy, {"t": time.time(), "tool": tool, "verdict": "ASK-WARN", "ids": g["ids"]})
        return 0
    why = "; ".join(f"{h['id']} {h['reason']}" for h in g["hits"][:3])
    sys.stderr.write(f"[awks] 已拦截（{g['verdict']}）：{why}\n"
                     f"[awks] 处理方式：先向用户说明风险并取得确认；或改用更安全的命令形式。\n")
    _log(policy, {"t": time.time(), "tool": tool, "verdict": g["verdict"], "ids": g["ids"],
                  "cmd": g.get("command", "")[:160]})
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
