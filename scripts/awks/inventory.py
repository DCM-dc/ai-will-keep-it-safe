"""What exists, and what changed since last time. No judgement here."""
from __future__ import annotations

import hashlib
from pathlib import Path

from .util import dump_json, human_size, iter_files, load_json, now_iso, top_extensions

STATE_NAME = "files.json"
MAX_BYTES = 2 * 1024 * 1024


def inventory(roots, ignore_patterns=(), depth=1, max_entries=40):
    """Group files by top-level directory: counts, size, main extensions."""
    buckets = {}
    for abs_path, rel in iter_files(roots, ignore_patterns):
        parts = rel.split("/")
        key = "/".join(parts[:depth]) if len(parts) > depth else "(root files)"
        try:
            size = abs_path.stat().st_size
        except OSError:
            continue
        b = buckets.setdefault(key, {"path": key, "files": 0, "bytes": 0, "paths": []})
        b["files"] += 1
        b["bytes"] += size
        b["paths"].append(rel)
    out = [{"path": k, "files": v["files"], "bytes": v["bytes"], "size": human_size(v["bytes"]),
            "top_ext": top_extensions(v["paths"])}
           for k, v in sorted(buckets.items(), key=lambda kv: -kv[1]["bytes"])]
    return out[:max_entries]


def _signature(path: Path, max_bytes: int) -> str:
    st = path.stat()
    if st.st_size > max_bytes:
        return f"size:{st.st_size}:mtime:{int(st.st_mtime)}"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def changed(roots, ignore_patterns=(), state_path=None, max_bytes=MAX_BYTES, update_state=True):
    """Files that are new, changed or removed since the recorded state."""
    prev = {}
    if state_path and Path(state_path).is_file():
        try:
            prev = load_json(state_path).get("files", {})
        except (OSError, ValueError):
            prev = {}
    cur = {}
    for abs_path, rel in iter_files(roots, ignore_patterns):
        try:
            cur[rel] = _signature(abs_path, max_bytes)
        except OSError:
            continue
    new = sorted(r for r in cur if r not in prev)
    mod = sorted(r for r in cur if r in prev and prev[r] != cur[r])
    removed = sorted(r for r in prev if r not in cur)
    if update_state and state_path:
        dump_json(state_path, {"state_version": 1, "updated_at": now_iso(),
                               "roots": [str(r) for r in roots], "files": cur})
    return {"new": new, "changed": mod, "removed": removed,
            "unchanged": len(cur) - len(new) - len(mod), "total": len(cur),
            "state": str(state_path) if state_path else None}
