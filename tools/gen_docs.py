#!/usr/bin/env python3
"""Render docs/capability-matrix.md and docs/rule-catalog.md from data/*.json.

    python3 tools/gen_docs.py

Keeps the human-readable catalogues in sync with the machine-readable rules.
"""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
BT = chr(96)  # backtick, kept out of f-strings for readability
DATA = ROOT / "data"
DOCS = ROOT / "docs"


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def render_capabilities() -> str:
    data = load("capability-matrix.json")
    out = ["# 能力矩阵：AI harness 现在能做什么", "",
           "由 " + BT + "tools/gen_docs.py" + BT + " 从 " + BT + "data/capability-matrix.json" + BT + " 生成，请勿手改。",
           "", data["note"], "",
           "| ID | 能力域 | 风险 | 默认策略 |", "|---|---|---|---|"]
    for a in data["areas"]:
        out.append(f"| {BT}{a['id']}{BT} | {a['name']} | {a['risk']} | {a['default']} |")
    out.append("")
    for a in data["areas"]:
        rules = ", ".join(BT + g + BT for g in a["guard_rules"])
        out += [f"## {a['id']} · {a['name']}", "",
                f"- 风险：**{a['risk']}**　默认策略：**{a['default']}**",
                f"- 守卫规则：{rules}",
                "", "**现在能做**", ""]
        out += [f"- {x}" for x in a["can_do"]]
        out += ["", "**常见事故**", ""]
        out += [f"- {x}" for x in a["typical_failures"]]
        out += ["", "**必检项**", ""]
        out += [f"- {x}" for x in a["must_check"]]
        out.append("")
    return "\n".join(out)


def render_rules() -> str:
    sig = load("signatures.json")["rules"]
    guard = load("guard-rules.json")["rules"]
    out = ["# 规则目录", "",
           "由 " + BT + "tools/gen_docs.py" + BT + " 从 " + BT + "data/*.json" + BT + " 生成，请勿手改。",
           "", f"文件签名 {len(sig)} 条，命令守卫 {len(guard)} 条。"
           "用 " + BT + "awks explain <规则ID>" + BT + " 查看单条说明。", ""]
    cats = {}
    for r in sig:
        cats.setdefault(r["category"], []).append(r)
    titles = {"exfil": "数据外发", "cred": "凭据访问", "persist": "持久化", "destruct": "破坏性操作",
              "obfusc": "混淆与管道执行", "supply": "供应链", "inject": "提示注入与隐藏指令",
              "ads": "广告与变现", "priv": "提权", "telemetry": "遥测", "secret": "硬编码密钥",
              "evasion": "逃逸与卫生", "agent": "助手配置", "hygiene": "卫生"}
    out += ["## 文件签名", ""]
    for cat, rs in cats.items():
        out += [f"### {titles.get(cat, cat)}（{cat}，{len(rs)} 条）", "",
                "| 规则 | 严重度 | 说明 | 建议 |", "|---|---|---|---|"]
        for r in rs:
            out.append(f"| {BT}{r['id']}{BT} | {r['severity']} | {r['desc']} | {r['fix']} |")
        out.append("")
    out += ["## 命令守卫", "", "| 规则 | 动作 | 原因 | 分类 |", "|---|---|---|---|"]
    for g in guard:
        out.append(f"| {BT}{g['id']}{BT} | {g['action']} | {g['reason']} | {g['category']} |")
    out.append("")
    return "\n".join(out)


def main() -> int:
    DOCS.mkdir(exist_ok=True)
    (DOCS / "capability-matrix.md").write_text(render_capabilities(), encoding="utf-8")
    (DOCS / "rule-catalog.md").write_text(render_rules(), encoding="utf-8")
    print("wrote docs/capability-matrix.md, docs/rule-catalog.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
