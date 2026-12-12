"""Compact, token-frugal digests (for the model) and a full Markdown report (for humans)."""
from __future__ import annotations

from .util import SEVERITY_RANK, human_size

MAX_LINE = 190
BT = chr(96)  # backtick, used when building Markdown tables


def _clip(line: str) -> str:
    return line if len(line) <= MAX_LINE else line[:MAX_LINE - 1] + "…"


def _fmt(f: dict, snippet=84) -> str:
    loc = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
    snip = (f.get("snippet") or "").replace("\n", " ")[:snippet]
    more = f" ×{f['count']}" if f.get("count", 1) > 1 else ""
    return _clip(f"  {f['severity'].upper():<8} {f['rule']:<12} {loc}  {snip}{more}")


def digest_scan(result, *, max_findings=12, accepted=0) -> str:
    s, c = result["summary"], result["counts"]
    lines = [
        _clip(f"AWKS SCAN verdict={s['verdict']} files={c['files']} "
              f"(new={c['new']} changed={c['changed']} unchanged={c['unchanged']} removed={c['removed']}) "
              f"size={human_size(c['bytes'])} time={result['duration_ms'] / 1000:.1f}s"),
    ]
    sev = " ".join(f"{k}={v}" for k, v in sorted(s["by_severity"].items(), key=lambda kv: -SEVERITY_RANK[kv[0]]))
    cats = " ".join(f"{k}={v}" for k, v in sorted(s["by_category"].items(), key=lambda kv: -kv[1])[:8])
    lines.append(_clip(f"severity: {sev or 'none'}  |  categories: {cats or 'none'}"))
    sk = c["skipped"]
    if any(sk.values()):
        lines.append(f"skipped: binary={sk['binary']} too_large={sk['too_large']} unreadable={sk['unreadable']}")
    findings = result["findings"]
    shown = findings[:max_findings]
    if shown:
        lines.append(f"top findings ({len(shown)}/{len(findings)})" + (f", {accepted} accepted hidden" if accepted else "") + ":")
        lines.extend(_fmt(f) for f in shown)
    else:
        lines.append("no findings")
    if s["top_files"]:
        lines.append("hot files: " + ", ".join(f"{p}({n})" for p, n, _ in s["top_files"][:5]))
    lines.append("next: awks explain <RULE-ID> | awks scan <path> --explain | report: .awks/report.md")
    return "\n".join(lines)


def digest_skill_audit(a: dict, max_issues=10) -> str:
    lines = [
        _clip(f"AWKS SKILL-AUDIT name={a['name']} verdict={a['verdict']} score={a['score']} "
              f"files={a['files']} capabilities={','.join(a['capabilities']) or 'none'}"),
    ]
    if a.get("description"):
        lines.append(_clip(f"description: {a['description'][:150]}"))
    if a.get("denylist_hits"):
        lines.append("known-bad indicators: " + ", ".join(h["value"] for h in a["denylist_hits"][:6]))
    if a.get("mismatch"):
        lines.append("NOTE: description does not mention what the skill actually does")
    if a.get("reasons"):
        lines.append("why: " + "; ".join(a["reasons"][:3]))
    if a.get("remote_hosts"):
        lines.append("remote hosts: " + ", ".join(f"{h}({n})" for h, n in a["remote_hosts"][:6]))
    issues = a["findings"][:max_issues]
    if issues:
        lines.append(f"issues ({len(issues)}/{a['total_findings']}):")
        lines.extend(_fmt(f) for f in issues)
    lines.append("next: " + a["next"])
    return "\n".join(lines)


def digest_guard(g: dict) -> str:
    if g["verdict"] == "ALLOW":
        return "AWKS GUARD verdict=ALLOW" + (" (safe command)" if g.get("fast_path") else "")
    parts = [f"AWKS GUARD verdict={g['verdict']} ids={','.join(g['ids'])}"]
    for h in g["hits"][:5]:
        parts.append(_clip(f"  {h['action'].upper():<5} {h['id']:<11} {h['reason']} | {h.get('segment', '')[:70]}"))
    parts.append("next: " + ("do not run; use a safer form or let the user do it" if g["verdict"] == "DENY"
                             else "explain the risk to the user and get confirmation first"))
    return "\n".join(parts)


def digest_fingerprint(p: dict) -> str:
    lines = [_clip(f"AWKS FINGERPRINT files={p['files']} loc={p['loc']} langs={','.join(p['languages'][:5])} "
                   f"docs={p['docs']['score']}/5 tests={'yes' if p['tests'] else 'no'}")]
    if p["situations"]:
        lines.append("likely situations:")
        for s in p["situations"]:
            lines.append(_clip(f"  [{s['confidence']:.1f}] {s['id']} {s['title']} — {s['evidence'][0] if s['evidence'] else ''}"))
            for e in s["evidence"][1:2]:
                lines.append(_clip(f"        {e}"))
    lines.append("review focus:")
    lines.extend("  - " + _clip(x) for x in p["review_focus"][:8])
    return "\n".join(lines)


def markdown_report(result, state=None, title="AWKS 安全扫描报告") -> str:
    s, c = result["summary"], result["counts"]
    out = [f"# {title}", "", f"- 生成时间：{result['generated_at']}",
           f"- 扫描范围：{', '.join(result['roots'])}",
           f"- 文件数：{c['files']}（新增 {c['new']} / 变更 {c['changed']} / 未变 {c['unchanged']} / 删除 {c['removed']}）",
           f"- 体积：{human_size(c['bytes'])}，耗时 {result['duration_ms'] / 1000:.1f}s",
           f"- 结论：**{s['verdict']}**", ""]
    out += ["## 严重度分布", "", "| 严重度 | 数量 |", "|---|---|"]
    for k in ("critical", "high", "medium", "low"):
        out.append(f"| {k} | {s['by_severity'].get(k, 0)} |")
    out += ["", "## 分类分布", "", "| 分类 | 数量 |", "|---|---|"]
    for k, v in sorted(s["by_category"].items(), key=lambda kv: -kv[1]):
        out.append(f"| {k} | {v} |")
    out += ["", "## 重点文件", "", "| 文件 | 发现数 | 最高严重度 |", "|---|---|---|"]
    for p, n, sev in s["top_files"]:
        out.append(f"| {BT}{p}{BT} | {n} | {sev} |")
    out += ["", "## 详细发现", ""]
    by_path = {}
    for f in result["findings"]:
        by_path.setdefault(f["path"], []).append(f)
    for path, fs in sorted(by_path.items(), key=lambda kv: -SEVERITY_RANK[kv[1][0]["severity"]]):
        out.append(f"### {BT}{path}{BT}")
        out.append("")
        out.append("| 行 | 规则 | 严重度 | 分类 | 片段 |")
        out.append("|---|---|---|---|---|")
        for f in fs:
            snip = (f["snippet"] or "").replace("|", "\\|")[:120]
            out.append(f"| {f['line']} | {f['rule']} | {f['severity']} | {f['category']} | {snip} |")
        out.append("")
    if state and state.get("decisions", {}).get("accepted"):
        out += ["## 已接受的风险", ""]
        for a in state["decisions"]["accepted"]:
            out.append(f"- {BT}{a['key']}{BT} — {a.get('note', '')} ({a.get('at', '')})")
        out.append("")
    out += ["## 后续动作", "",
            f"1. 逐条确认 critical/high 发现是否为误报（{BT}awks explain <RULE-ID>{BT}）。",
            f"2. 误报用 {BT}awks state accept <RULE-ID|路径> --note 原因{BT} 记录，之后不再重复报告。",
            f"3. 安装任何新技能前先跑 {BT}awks audit-skill <路径>{BT}。", ""]
    return "\n".join(out)
