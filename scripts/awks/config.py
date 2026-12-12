"""Single source of configuration: config.json in the skill root.

Every configurable value of this skill lives in that one file. Code reads it
through this module; nothing else hard-codes a default.
"""
from __future__ import annotations

import copy
import json
import os
from functools import lru_cache
from pathlib import Path

CONFIG_NAME = "config.json"
WHATS_NEW = ("always", "ask_me", "no")
ASK_MODES = ("block", "warn")

DEFAULTS = {
    "config_version": 1,
    "whats_new": "no",
    "first_run": {"whats_new_asked": False},
    "update": {"repo": "DCM-dc/ai-will-keep-it-safe", "branch": "main", "timeout_seconds": 20},
    "scan": {"incremental": True, "max_findings": 12, "max_bytes": 2097152, "max_files": 0,
             "redact": True, "ignore": [], "categories": []},
    "audit": {"max_issues": 10, "block_score": 60, "hard_block_score": 90, "review_score": 20,
              "block_on_critical": True},
    "guard": {"ask": "block", "log": True},
    "capabilities": {"overrides": {}},
    "paths": {"state_dir": ".awks"},
    "fingerprint": {"max_files": 3000},
}


def skill_root() -> Path:
    return Path(__file__).resolve().parents[2]


def config_path() -> Path:
    env = os.environ.get("AWKS_CONFIG")
    return Path(env) if env else skill_root() / CONFIG_NAME


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def merge_defaults(user_cfg: dict) -> dict:
    """Add keys introduced by a newer version, keep every value the user set."""
    return _deep_merge(DEFAULTS, {k: v for k, v in (user_cfg or {}).items() if not k.startswith("_")})


@lru_cache(maxsize=4)
def _load_cached(path: str, mtime: float) -> dict:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    return merge_defaults(raw)


def load(path=None) -> dict:
    p = Path(path) if path else config_path()
    try:
        mtime = p.stat().st_mtime
    except OSError:
        mtime = 0.0
    return copy.deepcopy(_load_cached(str(p), mtime))


def get(cfg: dict, dotted: str, default=None):
    cur = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def set_value(cfg: dict, dotted: str, value) -> dict:
    parts = dotted.split(".")
    cur = cfg
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value
    return cfg


def parse_value(text: str):
    """Turn a CLI string into JSON when it looks like JSON, else keep it as text."""
    t = text.strip()
    if t.lower() in ("true", "false"):
        return t.lower() == "true"
    if t.lower() in ("null", "none"):
        return None
    if t.startswith(("{", "[")) or (t and (t[0].isdigit() or t[0] == "-")):
        try:
            return json.loads(t)
        except ValueError:
            return text
    return text


def validate(cfg: dict) -> list:
    errors = []
    if cfg.get("whats_new") not in WHATS_NEW:
        errors.append(f"whats_new 必须是 {', '.join(WHATS_NEW)} 之一，当前为 {cfg.get('whats_new')!r}")
    if get(cfg, "guard.ask") not in ASK_MODES:
        errors.append(f"guard.ask 必须是 {', '.join(ASK_MODES)} 之一")
    for key in ("scan.max_findings", "scan.max_bytes", "audit.max_issues", "audit.block_score",
                "audit.hard_block_score", "audit.review_score", "update.timeout_seconds"):
        v = get(cfg, key)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            errors.append(f"{key} 必须是非负整数")
    for key in ("scan.ignore", "scan.categories"):
        if not isinstance(get(cfg, key), list):
            errors.append(f"{key} 必须是数组")
    if not isinstance(get(cfg, "capabilities.overrides"), dict):
        errors.append("capabilities.overrides 必须是对象")
    return errors


def save(cfg: dict, path=None) -> Path:
    p = Path(path) if path else config_path()
    out = {k: v for k, v in cfg.items() if not k.startswith("_")}
    p.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _load_cached.cache_clear()
    return p


def describe(cfg: dict) -> list:
    """[(dotted_key, value, doc)] for every leaf, using _doc from the file when present."""
    try:
        docs = json.loads(config_path().read_text(encoding="utf-8")).get("_doc", {})
    except (OSError, ValueError):
        docs = {}
    rows = []

    def walk(node, prefix):
        for k, v in node.items():
            key = f"{prefix}{k}"
            if isinstance(v, dict) and v:
                walk(v, key + ".")
            else:
                rows.append((key, v, docs.get(key, "")))
    walk({k: v for k, v in cfg.items() if not k.startswith("_")}, "")
    return rows
