"""Signature scanner: walk files, apply rules, produce findings + per-file state."""
from __future__ import annotations

import bisect
import re
import time
from pathlib import Path

from .signatures import Rule
from .util import (SEVERITY_RANK, VERSION, human_size, is_binary, iter_files, match_any,
                   now_iso, redact, sha256_bytes, top_extensions)

MAX_BYTES = 2 * 1024 * 1024
SNIPPET_LIMIT = 180


def _line_starts(text: str) -> list:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def _line_of(starts: list, pos: int) -> int:
    return bisect.bisect_right(starts, pos)


def _line_text(text: str, starts: list, pos: int) -> str:
    i = bisect.bisect_right(starts, pos) - 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[starts[i]:end].strip()


def _apply(rule: Rule, text, rel: str, size: int, starts):
    """Return (hits, total) where hits is a list of (line, snippet)."""
    hits, total = [], 0
    if rule.scope == "name":
        if rule.regex.search(rel):
            hits.append((0, rel))
            total = 1
        return hits, total
    if rule.scope == "size":
        if size > int(rule.extra.get("max_bytes", 0)):
            hits.append((0, human_size(size)))
            total = 1
        return hits, total
    if rule.scope == "line_len":
        if text is None:
            return hits, total
        longest = max((len(l) for l in text.split("\n")), default=0)
        if longest > int(rule.extra.get("max_len", 0)):
            hits.append((0, f"最长行 {longest} 字符"))
            total = 1
        return hits, total
    if text is None or rule.regex is None:
        return hits, total
    for m in rule.regex.finditer(text):
        total += 1
        if len(hits) < rule.max_hits:
            if rule.scope == "line":
                hits.append((_line_of(starts, m.start()), _line_text(text, starts, m.start())))
            else:
                hits.append((_line_of(starts, m.start()), m.group(0)[:120]))
    return hits, total


def scan_file(abs_path: Path, rel: str, rules, *, max_bytes=MAX_BYTES, redact_snippets=True,
              keep_text=False):
    """Scan one file. Returns (meta, findings) or (meta, findings, text)."""
    st = abs_path.stat()
    size = st.st_size
    meta = {"size": size, "mtime": int(st.st_mtime), "hash": "", "skipped": None}
    text = None
    data = b""
    if size > max_bytes:
        meta["skipped"] = "too_large"
        meta["hash"] = f"size:{size}:mtime:{meta['mtime']}"
    else:
        data = abs_path.read_bytes()
        meta["hash"] = sha256_bytes(data)
        if is_binary(data):
            meta["skipped"] = "binary"
        else:
            text = data.decode("utf-8", errors="replace")
    starts = _line_starts(text) if text is not None else []
    findings = []
    for rule in rules:
        if rule.globs and not match_any(rel, rule.globs):
            continue
        hits, total = _apply(rule, text, rel, size, starts)
        for line, snippet in hits:
            findings.append({
                "rule": rule.id, "category": rule.category, "severity": rule.severity,
                "path": rel, "line": line,
                "snippet": redact(snippet[:SNIPPET_LIMIT]) if redact_snippets else snippet[:SNIPPET_LIMIT],
                "count": total,
            })
    if keep_text:
        return meta, findings, text
    return meta, findings


def scan(roots, rules, *, ignore_patterns=(), max_bytes=MAX_BYTES, state=None,
         incremental=False, redact_snippets=True, max_files=None, categories=None,
         keep_text=False):
    """Scan roots. With incremental=True and a state, unchanged files reuse cached findings."""
    t0 = time.time()
    if categories:
        rules = [r for r in rules if r.category in categories]
    rule_map = {r.id: r for r in rules}
    prev_files = (state or {}).get("files", {})
    findings, files, seen, texts = [], {}, set(), {}
    skipped = {"binary": 0, "too_large": 0, "unreadable": 0}
    counts = {"new": 0, "changed": 0, "unchanged": 0}
    total_bytes = 0
    for abs_path, rel in iter_files(roots, ignore_patterns, max_files=max_files):
        seen.add(rel)
        prev = prev_files.get(rel)
        try:
            if incremental and prev and prev.get("findings") is not None and \
                    _same_file(abs_path, prev, max_bytes):
                meta = {"size": prev.get("size", 0), "mtime": prev.get("mtime", 0),
                        "hash": prev.get("hash", ""), "skipped": prev.get("skipped")}
                file_findings = _rehydrate(prev["findings"], rule_map)
                counts["unchanged"] += 1
            else:
                out = scan_file(abs_path, rel, rules, max_bytes=max_bytes,
                                  redact_snippets=redact_snippets, keep_text=keep_text)
                meta, file_findings = out[0], out[1]
                if keep_text and len(out) > 2 and out[2] is not None:
                    texts[rel] = out[2]
                counts["new" if prev is None else "changed"] += 1
        except (OSError, ValueError) as exc:
            skipped["unreadable"] += 1
            files[rel] = {"hash": "", "size": 0, "mtime": 0, "sev": None, "ids": [],
                          "findings": [], "error": str(exc)[:120]}
            continue
        if meta["skipped"]:
            skipped[meta["skipped"]] += 1
        total_bytes += meta["size"]
        sev = None
        ids = []
        for f in file_findings:
            if sev is None or SEVERITY_RANK[f["severity"]] > SEVERITY_RANK[sev]:
                sev = f["severity"]
            if f["rule"] not in ids:
                ids.append(f["rule"])
        files[rel] = {"hash": meta["hash"], "size": meta["size"], "mtime": meta["mtime"],
                      "skipped": meta["skipped"], "sev": sev, "ids": ids,
                      "findings": file_findings}
        findings.extend(file_findings)

    removed = sorted(p for p in prev_files if p not in seen) if state else []
    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["path"], f["line"]))
    result = {
        "tool": "awks", "version": VERSION, "generated_at": now_iso(),
        "roots": [str(r) for r in roots], "duration_ms": int((time.time() - t0) * 1000),
        "counts": {"files": len(files), "bytes": total_bytes, "skipped": skipped,
                   **counts, "removed": len(removed), "removed_paths": removed[:50],
                   "findings": len(findings)},
        "findings": findings,
        "files": files,
    }
    if keep_text:
        result["texts"] = texts
    result["summary"] = summarize(result)
    return result


def _same_file(abs_path: Path, prev: dict, max_bytes: int) -> bool:
    try:
        st = abs_path.stat()
    except OSError:
        return False
    if st.st_size != prev.get("size"):
        return False
    if st.st_size > max_bytes:
        return prev.get("hash") == f"size:{st.st_size}:mtime:{int(st.st_mtime)}"
    try:
        return sha256_bytes(abs_path.read_bytes()) == prev.get("hash")
    except OSError:
        return False


def _rehydrate(cached, rule_map):
    out = []
    for f in cached:
        rule = rule_map.get(f.get("rule"))
        out.append({
            "rule": f.get("rule"), "category": f.get("category") or (rule.category if rule else "?"),
            "severity": f.get("severity") or (rule.severity if rule else "low"),
            "path": f.get("path"), "line": f.get("line", 0),
            "snippet": f.get("snippet", ""), "count": f.get("count", 1),
        })
    return out


def summarize(result: dict) -> dict:
    by_sev, by_cat, by_rule, per_file = {}, {}, {}, {}
    for f in result["findings"]:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
        e = per_file.setdefault(f["path"], {"count": 0, "sev": f["severity"]})
        e["count"] += 1
        if SEVERITY_RANK[f["severity"]] > SEVERITY_RANK[e["sev"]]:
            e["sev"] = f["severity"]
    top_files = sorted(per_file.items(), key=lambda kv: (-SEVERITY_RANK[kv[1]["sev"]], -kv[1]["count"]))[:10]
    if by_sev.get("critical"):
        verdict = "CRITICAL"
    elif by_sev.get("high"):
        verdict = "HIGH"
    elif by_sev.get("medium"):
        verdict = "MEDIUM"
    elif by_sev.get("low"):
        verdict = "LOW"
    else:
        verdict = "CLEAN"
    return {"verdict": verdict, "by_severity": by_sev, "by_category": by_cat,
            "rules_hit": by_rule, "top_files": [[p, v["count"], v["sev"]] for p, v in top_files]}


def inventory(roots, ignore_patterns=(), depth=1):
    """Top-level directory inventory for the first-run 'which do we check?' question."""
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
    out = []
    for key, b in sorted(buckets.items(), key=lambda kv: -kv[1]["bytes"]):
        out.append({"path": key, "files": b["files"], "bytes": b["bytes"],
                    "size": human_size(b["bytes"]), "top_ext": top_extensions(b["paths"])})
    return out
