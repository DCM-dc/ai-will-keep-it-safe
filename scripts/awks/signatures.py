"""Load and compile the file-content signature rules from data/signatures.json."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Rule:
    id: str
    category: str
    severity: str
    desc: str
    why: str = ""
    fix: str = ""
    scope: str = "line"      # line | file | chars | name | size | line_len
    flags: str = "i"
    globs: list | None = None
    max_hits: int = 3
    regex: re.Pattern | None = None
    note: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(self.severity, 0)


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


def _ranges_to_class(ranges) -> str:
    parts = []
    for r in ranges:
        if "-" in r:
            lo, hi = r.split("-", 1)
            parts.append(f"{chr(int(lo, 16))}-{chr(int(hi, 16))}")
        else:
            parts.append(re.escape(chr(int(r, 16))))
    return "[" + "".join(parts) + "]"


def load_rules(path=None) -> list:
    p = Path(path) if path else data_dir() / "signatures.json"
    raw = json.loads(p.read_text(encoding="utf-8"))
    known = {"id", "category", "severity", "desc", "why", "fix", "scope", "flags",
             "globs", "max_hits", "pattern", "ranges", "note"}
    out = []
    for d in raw["rules"]:
        regex = None
        if d.get("pattern"):
            regex = _compile(d["pattern"], d.get("flags", "i"))
        elif d.get("ranges"):
            regex = _compile(_ranges_to_class(d["ranges"]), "")
        out.append(Rule(
            id=d["id"], category=d["category"], severity=d["severity"],
            desc=d.get("desc", ""), why=d.get("why", ""), fix=d.get("fix", ""),
            scope=d.get("scope", "line"), flags=d.get("flags", "i"),
            globs=d.get("globs"), max_hits=int(d.get("max_hits", 3)), regex=regex,
            note=d.get("note", ""),
            extra={k: v for k, v in d.items() if k not in known},
        ))
    return out


def load_guard_rules(path=None) -> list:
    p = Path(path) if path else data_dir() / "guard-rules.json"
    raw = json.loads(p.read_text(encoding="utf-8"))
    out = []
    for d in raw["rules"]:
        out.append({
            "id": d["id"], "action": d["action"], "reason": d["reason"],
            "scope": d.get("scope", "segment"), "category": d.get("category", "general"),
            "regex": _compile(d["pattern"], d.get("flags", "i")),
        })
    return out


def load_denylist(path=None) -> list:
    p = Path(path) if path else data_dir() / "denylist.json"
    return json.loads(p.read_text(encoding="utf-8")).get("indicators", [])


def load_allowlist(path=None) -> dict:
    p = Path(path) if path else data_dir() / "allowlist.json"
    return json.loads(p.read_text(encoding="utf-8"))


def by_id(rules) -> dict:
    return {r.id: r for r in rules}
