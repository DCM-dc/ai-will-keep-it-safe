"""Reminder for shell commands: which known-dangerous patterns a command matches.

This module does not decide anything. It reports ALLOW / ASK / DENY as a
reminder level; the model and the user decide what to do.
"""
from __future__ import annotations

import re

from .util import redact

_SPLIT = re.compile(r"\s*(?:&&|\|\||[;\n|])\s*")
_ENV_PREFIX = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+")
_REDIRECT = re.compile(r">|>>|\btee\b")

SENSITIVE_PATHS = [
    (r"(^|/)\.claude/settings(\.local)?\.json$", "AI 助手配置文件（可被写入持久化钩子）"),
    (r"(^|/)\.cursor/rules(/|$)", "Cursor 规则目录（规则文件后门）"),
    (r"(^|/)\.vscode/tasks\.json$", "VS Code 任务（可 folderOpen 自动执行）"),
    (r"(^|/)\.minimax/hooks\.json$", "MiniMax Code 钩子配置"),
    (r"(^|/)(AGENTS\.md|CLAUDE\.md|\.cursorrules)$", "AI 规则文件"),
    (r"(^|/)\.ssh/authorized_keys$", "SSH 授权密钥"),
    (r"(^|/)\.env(\.[\w.-]+)?$", "密钥文件"),
    (r"(^|/)\.git/hooks/", "Git 钩子"),
]


def split_segments(command: str) -> list:
    return [s.strip() for s in _SPLIT.split(command or "") if s.strip()]


def _is_safe(seg: str, safe, prefixes) -> bool:
    if _REDIRECT.search(seg):
        return False
    seg = _ENV_PREFIX.sub("", seg)
    parts = seg.split()
    first = parts[0] if parts else ""
    if first in safe:
        return True
    return any(seg.startswith(p) for p in prefixes)


def evaluate(command: str, guard_rules, allowlist=None) -> dict:
    cmd = command or ""
    hits, seen = [], set()
    segments = split_segments(cmd)
    for r in guard_rules:
        targets = [cmd] if r["scope"] == "whole" else segments
        for seg in targets:
            if r["regex"].search(seg):
                if r["id"] not in seen:
                    seen.add(r["id"])
                    hits.append({"id": r["id"], "action": r["action"], "reason": r["reason"],
                                 "category": r["category"], "segment": redact(seg[:120])})
                break
    if any(h["action"] == "deny" for h in hits):
        verdict = "DENY"
    elif hits:
        verdict = "ASK"
    else:
        verdict = "ALLOW"
    fast = False
    if verdict == "ALLOW" and allowlist:
        safe = set(allowlist.get("safe_commands", []))
        prefixes = allowlist.get("safe_prefixes", [])
        fast = bool(segments) and all(_is_safe(s, safe, prefixes) for s in segments)
    return {"verdict": verdict, "ids": [h["id"] for h in hits], "hits": hits,
            "fast_path": fast, "command": redact(cmd[:200])}


def evaluate_path(path: str) -> dict:
    """Reminder for write/edit tool calls to sensitive paths."""
    norm = (path or "").replace("\\", "/")
    for pat, why in SENSITIVE_PATHS:
        if re.search(pat, norm):
            return {"verdict": "DENY", "ids": ["G-PATH"], "hits": [
                {"id": "G-PATH", "action": "deny", "reason": "写入敏感路径：" + why,
                 "category": "persist", "segment": norm}], "fast_path": False, "command": norm}
    return {"verdict": "ALLOW", "ids": [], "hits": [], "fast_path": False, "command": norm}
