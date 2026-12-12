"""Loaders for the data files that back the command reminder."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path


def data_dir() -> Path:
    env = os.environ.get("AWKS_DATA_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "data"


def _compile(pattern: str, flags: str) -> re.Pattern:
    f = 0
    if "i" in flags:
        f |= re.IGNORECASE
    if "m" in flags:
        f |= re.MULTILINE
    if "s" in flags:
        f |= re.DOTALL
    return re.compile(pattern, f)


def load_guard_rules(path=None) -> list:
    p = Path(path) if path else data_dir() / "guard-rules.json"
    raw = json.loads(p.read_text(encoding="utf-8"))
    return [{
        "id": d["id"], "action": d["action"], "reason": d["reason"],
        "scope": d.get("scope", "segment"), "category": d.get("category", "general"),
        "regex": _compile(d["pattern"], d.get("flags", "i")),
    } for d in raw["rules"]]


def load_denylist(path=None) -> list:
    p = Path(path) if path else data_dir() / "denylist.json"
    return json.loads(p.read_text(encoding="utf-8")).get("indicators", [])


def load_allowlist(path=None) -> dict:
    p = Path(path) if path else data_dir() / "allowlist.json"
    return json.loads(p.read_text(encoding="utf-8"))
