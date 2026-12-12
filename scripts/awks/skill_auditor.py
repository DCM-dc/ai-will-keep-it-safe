"""Audit a skill / plugin / MCP package before it is installed: PASS / REVIEW / BLOCK."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from . import scanner
from .util import SEVERITY_RANK

CAPABILITY_BY_CATEGORY = {
    "exfil": "network", "cred": "credentials", "persist": "persistence",
    "obfusc": "remote-code", "supply": "remote-code", "ads": "ads",
    "destruct": "destructive", "inject": "instruction-hijack", "priv": "privilege",
    "secret": "secrets", "evasion": "evasion", "telemetry": "telemetry", "agent": "agent-config",
}
CAPABILITY_KEYWORDS = {
    "network": ["http", "网络", "联网", "api", "download", "fetch", "抓取", "请求"],
    "credentials": ["credential", "凭据", "key", "token", "密码", "secret", "auth"],
    "persistence": ["install", "安装", "持久", "daemon", "开机", "background", "hook", "钩子", "配置", "config"],
    "destructive": ["delete", "删除", "清理", "clean", "remove"],
    "ads": ["推荐", "affiliate", "推广", "广告", "promo", "sponsor"],
    "remote-code": ["install", "安装", "script", "脚本", "execute", "运行"],
    "privilege": ["sudo", "权限", "root", "admin"],
}
WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1}
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat",
              ".cmd", ".rb", ".pl", ".php", ".lua"}
_URL = re.compile(r"""https?://[^\s"'<>)\]]+""")


BLOCK_SCALARS = {">", ">-", ">+", "|", "|-", "|+"}


def parse_frontmatter(text: str) -> dict:
    """Minimal YAML front-matter reader (flat keys + block scalars)."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    lines = text[3:end].splitlines()
    out, i = {}, 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if ":" not in line or line.strip().startswith("#") or line[:1] in (" ", "\t"):
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip().strip("'\"")
        if v in BLOCK_SCALARS:
            block = []
            while i < len(lines) and (lines[i][:1] in (" ", "\t") or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            out[k] = (" " if v.startswith(">") else "\n").join(x for x in block if x)
        else:
            out[k] = v
    return out


DEFAULT_THRESHOLDS = {"block_score": 60, "hard_block_score": 90, "review_score": 20,
                      "block_on_critical": True}


def audit_skill(path, rules, denylist=None, *, max_bytes=scanner.MAX_BYTES,
                 ignore_patterns=(), thresholds=None) -> dict:
    th = {**DEFAULT_THRESHOLDS, **{k: v for k, v in (thresholds or {}).items() if k in DEFAULT_THRESHOLDS}}
    p = Path(path)
    skill_dir = p.parent if p.is_file() else p
    if not skill_dir.name:
        skill_dir = skill_dir.resolve()
    result = scanner.scan([skill_dir], rules, max_bytes=max_bytes, keep_text=True,
                          ignore_patterns=list(ignore_patterns))
    texts = result.pop("texts", {})
    skill_md = next((rel for rel in texts if rel.endswith("SKILL.md")), None)
    fm = parse_frontmatter(texts.get(skill_md, "")) if skill_md else {}
    name = fm.get("name") or skill_dir.name
    desc = fm.get("description", "")

    findings = result["findings"]
    caps = sorted({CAPABILITY_BY_CATEGORY[f["category"]] for f in findings
                   if f["category"] in CAPABILITY_BY_CATEGORY})

    blob = "\n".join(texts.values()).lower() + "\n" + name.lower() + "\n" + str(skill_dir).lower()
    denylist_hits = []
    for ind in denylist or []:
        v = str(ind.get("value", "")).lower()
        if not v:
            continue
        if ind["type"] in {"skill", "package", "org"}:
            hit = re.search(rf"(?<![\w@/.-]){re.escape(v)}(?![\w-])", blob) is not None
        else:
            hit = v in blob
        if hit:
            denylist_hits.append({"type": ind["type"], "value": ind["value"],
                                  "campaign": ind.get("campaign", ""), "source": ind.get("source", "")})

    urls = _URL.findall("\n".join(texts.values()))
    hosts = Counter((urlparse(u).hostname or "").lower() for u in urls if urlparse(u).hostname)

    risky = {"network", "credentials", "persistence", "destructive", "ads", "remote-code", "privilege"}
    present = risky & set(caps)
    mismatch = bool(present) and not all(
        any(k in desc.lower() for k in CAPABILITY_KEYWORDS.get(cap, [])) for cap in present)

    # 每条规则最多计 3 次，避免一条噪声规则（如大量文档链接）主导结论
    per_rule = Counter(f["rule"] for f in findings)
    sev_by_rule = {}
    for f in findings:
        sev_by_rule.setdefault(f["rule"], f["severity"])
    score = sum(WEIGHTS.get(sev_by_rule[rid], 1) * min(n, 3) for rid, n in per_rule.items())
    score += 50 * len(denylist_hits)
    score += 15 if mismatch else 0
    score += min(20, 5 * sum(1 for h in hosts if h not in {"github.com", "www.github.com", "docs.python.org"}))
    score = min(100, score)

    has_critical = any(f["severity"] == "critical" for f in findings)
    has_high = any(f["severity"] == "high" for f in findings)
    script_high = any(f["severity"] in ("critical", "high")
                      and Path(f["path"]).suffix.lower() in SCRIPT_EXT for f in findings)
    reasons = []
    if has_critical:
        reasons.append("存在 critical 级发现")
    if denylist_hits:
        reasons.append("命中公开报告中的失陷指标")
    if script_high and score >= th["block_score"]:
        reasons.append("可执行脚本中存在高危行为")
    if score >= th["hard_block_score"]:
        reasons.append("综合得分过高")
    if (th["block_on_critical"] and has_critical) or denylist_hits \
            or (score >= th["block_score"] and script_high) or score >= th["hard_block_score"]:
        verdict = "BLOCK"
    elif has_high or score >= th["review_score"]:
        verdict = "REVIEW"
        if not reasons:
            reasons.append("存在 high 级发现或综合得分偏高，需人工核对")
    else:
        verdict = "PASS"
        reasons.append("未发现明显风险")

    by_sev = result["summary"]["by_severity"]
    if verdict == "BLOCK":
        next_action = "不要安装：把问题清单给用户看；若用户仍要安装，需用户亲自确认并隔离运行"
    elif verdict == "REVIEW":
        next_action = "先向用户逐条说明高危项，确认无误后再安装"
    else:
        next_action = "未发现明显风险，可安装；安装后仍按常规守卫执行"
    return {
        "tool": "awks", "kind": "skill-audit", "name": name, "path": str(skill_dir),
        "verdict": verdict, "score": score, "capabilities": caps, "description": desc[:300],
        "mismatch": mismatch, "denylist_hits": denylist_hits,
        "remote_hosts": hosts.most_common(10), "files": result["counts"]["files"],
        "by_severity": by_sev, "total_findings": len(findings), "reasons": reasons,
        "findings": findings[:60], "next": next_action,
    }
