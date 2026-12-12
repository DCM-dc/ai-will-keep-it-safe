"""State file: baseline hashes, cached findings and the user's decisions.

The state is what makes repeat checks cheap: unchanged files are not re-scanned
and already-accepted findings are not re-reported.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .config import get as cfg_get, load as cfg_load
from .util import VERSION, dump_json, load_json, now_iso

STATE_VERSION = 1


def state_path(cwd=None, explicit=None) -> Path:
    if explicit:
        return Path(explicit)
    env = os.environ.get("AWKS_STATE")
    if env:
        return Path(env)
    return Path(cwd or ".") / cfg_get(cfg_load(), "paths.state_dir", ".awks") / "safety-state.json"


def load_state(path):
    p = Path(path)
    if not p.is_file():
        return None
    try:
        data = load_json(p)
    except (json.JSONDecodeError, OSError):
        return None
    if data.get("state_version") != STATE_VERSION:
        return None
    return data


def _decisions(previous, new):
    base = {"excluded": [], "accepted": []}
    if previous:
        base.update(previous.get("decisions", {}))
    if new:
        base.update(new)
    return base


def build_state(result, roots, previous=None, decisions=None) -> dict:
    return {
        "state_version": STATE_VERSION,
        "tool_version": VERSION,
        "updated_at": now_iso(),
        "roots": [str(r) for r in roots],
        "decisions": _decisions(previous, decisions),
        "summary": result["summary"],
        "counts": result["counts"],
        "files": result["files"],
    }


def save_state(path, state) -> None:
    dump_json(path, state)


def accept(state, key: str, note: str = "") -> dict:
    """Record an accepted risk. key: RULE-ID | path/to/file | path/to/file:RULE-ID."""
    acc = state.setdefault("decisions", {}).setdefault("accepted", [])
    if not any(a.get("key") == key for a in acc):
        acc.append({"key": key, "note": note, "at": now_iso()})
    return state


def is_accepted(state, finding: dict) -> bool:
    """Accepted keys: RULE-ID | path/to/file | path/to/dir | path/to/file:RULE-ID."""
    if not state:
        return False
    path, rule = finding["path"], finding["rule"]
    for a in state.get("decisions", {}).get("accepted", []):
        key = a.get("key") or ""
        if key in (rule, path, f"{path}:{rule}"):
            return True
        if ":" in key and key.rsplit(":", 1)[1] == rule and path.startswith(key.rsplit(":", 1)[0].rstrip("/") + "/"):
            return True
        if path.startswith(key.rstrip("/") + "/") and ":" not in key:
            return True
    return False


def filter_accepted(state, findings):
    kept, suppressed = [], 0
    for f in findings:
        if is_accepted(state, f):
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def diff(previous, result) -> dict:
    """What changed since the stored baseline (by file hash)."""
    prev_files = (previous or {}).get("files", {})
    cur_files = result["files"]
    new = [p for p in cur_files if p not in prev_files]
    changed = [p for p in cur_files if p in prev_files and cur_files[p].get("hash") != prev_files[p].get("hash")]
    removed = [p for p in prev_files if p not in cur_files]
    return {"new": sorted(new), "changed": sorted(changed), "removed": sorted(removed)}
