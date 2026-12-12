"""Shared helpers: paths, hashing, redaction, file walking."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import time
from pathlib import Path


def _read_version() -> str:
    """Version string comes from VERSION.json so code and updater never drift."""
    try:
        return json.loads((Path(__file__).resolve().parents[2] / "VERSION.json")
                          .read_text(encoding="utf-8")).get("version", "0.0.0")
    except (OSError, ValueError):
        return "0.0.0"


VERSION = _read_version()

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

DEFAULT_IGNORE_DIRS = {
    ".git", ".hg", ".svn", ".awks", "node_modules", "bower_components", "vendor", "venv",
    ".venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    ".nox", "dist", "build", "target", "out", ".next", ".nuxt", ".svelte-kit",
    ".cache", ".gradle", ".idea", "site-packages", ".terraform", "coverage",
    "htmlcov", ".parcel-cache", ".turbo", ".mypy", ".ipynb_checkpoints",
}
SKIP_FILES = {".DS_Store", "Thumbs.db"}

_SECRET_KV = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|password|passwd|authorization|bearer|private[_-]?key)\b"""
    r"""(\s*[:=]\s*)(".*?"|'.*?'|\S+)"""
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-]{24,}")


def redact(text: str) -> str:
    """Mask secrets before anything is printed into a model context or a report."""
    if not text:
        return text
    text = _SECRET_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", text)
    text = _EMAIL.sub(lambda m: m.group(0)[0] + "***@" + m.group(0).split("@", 1)[1], text)
    text = _LONG_TOKEN.sub(lambda m: m.group(0)[:4] + f"…<{len(m.group(0))}>", text)
    return text


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}GB"


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dump_json(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def match_any(rel: str, patterns) -> bool:
    if not patterns:
        return False
    name = os.path.basename(rel)
    for p in patterns:
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p):
            return True
        if p.endswith("/") and (rel == p.rstrip("/") or rel.startswith(p)):
            return True
    return False


def load_ignore_file(path) -> list:
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def iter_files(roots, ignore_patterns=(), ignore_dirs=None, max_files=None):
    """Yield (abs_path, rel_path). rel_path is relative to its root (prefixed by
    the root name when several roots are given)."""
    roots = [Path(r) for r in roots]
    ignore_dirs = DEFAULT_IGNORE_DIRS if ignore_dirs is None else ignore_dirs
    multi = len(roots) > 1
    count = 0
    for root in roots:
        if not root.exists():
            continue
        root = root.resolve()
        prefix = root.name + "/" if multi else ""
        if root.is_file():
            yield root, prefix + root.name
            count += 1
            if max_files and count >= max_files:
                return
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            rel_dir = os.path.relpath(dirpath, root)
            rel_dir = "" if rel_dir == "." else rel_dir
            keep = []
            for d in sorted(dirnames):
                if d in ignore_dirs:
                    continue
                cand = f"{rel_dir}/{d}" if rel_dir else d
                if match_any(cand, ignore_patterns) or match_any(prefix + cand, ignore_patterns) \
                        or os.path.islink(os.path.join(dirpath, d)):
                    continue
                keep.append(d)
            dirnames[:] = keep
            for f in sorted(filenames):
                if f in SKIP_FILES:
                    continue
                rel = f"{rel_dir}/{f}" if rel_dir else f
                rel_out = prefix + rel.replace(os.sep, "/")
                if match_any(rel, ignore_patterns) or match_any(rel_out, ignore_patterns):
                    continue
                full = os.path.join(dirpath, f)
                if os.path.islink(full):
                    continue
                yield Path(full), rel_out
                count += 1
                if max_files and count >= max_files:
                    return


def top_extensions(paths, limit=6):
    counts = {}
    for p in paths:
        ext = os.path.splitext(p)[1].lower() or "(none)"
        counts[ext] = counts.get(ext, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
