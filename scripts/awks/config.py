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
CONFIG_VERSION = 2
WHATS_NEW = ("always", "ask_me", "no")

DEFAULTS = {
    "config_version": CONFIG_VERSION,
    "whats_new": "no",
    "first_run": {"whats_new_asked": False},
    "update": {"repo": "DCM-dc/ai-will-keep-it-safe", "branch": "main", "timeout_seconds": 20},
    "inventory": {"max_entries": 40, "max_bytes": 2097152},
    "review": {"max_files_per_run": 30},
    "guard": {"log": True},
    "capabilities": {"overrides": {}},
    "paths": {"state_dir": ".awks"},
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


def merge_defaults(user_cfg: dict, drop_unknown: bool = False) -> dict:
    """Add keys introduced by a newer version, keep every value the user set.

    drop_unknown removes top-level keys this version no longer knows (used when
    migrating a config written for an older version).
    """
    clean = {k: v for k, v in (user_cfg or {}).items() if not k.startswith("_")}
    clean = _keep_known(clean, DEFAULTS, drop_unknown)
    return _deep_merge(DEFAULTS, clean)


def _keep_known(node: dict, template: dict, drop_top: bool) -> dict:
    """Inside known sections keep only keys this version knows.

    Unknown top-level keys are dropped only when migrating an older config;
    a config from a newer version keeps them so nothing is lost on downgrade.
    """
    out = {}
    for k, v in node.items():
        if k not in template:
            if not drop_top:
                out[k] = v
            continue
        t = template[k]
        out[k] = _keep_known(v, t, True) if isinstance(v, dict) and isinstance(t, dict) else v
    return out


def migrate(user_cfg: dict) -> dict:
    """Merge a raw config file dict; older configs lose keys that no longer exist."""
    version = (user_cfg or {}).get("config_version", 0)
    try:
        old = int(version) < CONFIG_VERSION
    except (TypeError, ValueError):
        old = True
    cfg = merge_defaults(user_cfg, drop_unknown=old)
    cfg["config_version"] = CONFIG_VERSION
    return cfg


@lru_cache(maxsize=4)
def _load_cached(path: str, mtime: float) -> dict:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    return migrate(raw)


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
    for key in ("inventory.max_entries", "inventory.max_bytes", "review.max_files_per_run",
                "update.timeout_seconds"):
        v = get(cfg, key)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            errors.append(f"{key} 必须是非负整数")
    if not isinstance(get(cfg, "capabilities.overrides"), dict):
        errors.append("capabilities.overrides 必须是对象")
    if not isinstance(get(cfg, "guard.log"), bool):
        errors.append("guard.log 必须是 true 或 false")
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
