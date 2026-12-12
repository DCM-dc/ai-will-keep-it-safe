#!/usr/bin/env python3
"""Render docs/capability-matrix.md and docs/rule-catalog.md from data/*.json.

    python3 tools/gen_docs.py
"""
from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DOCS = ROOT / "docs"
BT = chr(96)


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def render_capabilities() -> str:
    data = load("capability-matrix.json")
    out = ["# 能力矩阵：AI 现在能做什么", "",
           "由 " + BT + "tools/gen_docs.py" + BT + " 从 " + BT + "data/capability-matrix.json" + BT + " 生成，请勿手改。",
           "", data["note"], "",
           "| ID | 能力域 | 风险 | 建议默认策略 |", "|---|---|---|---|"]
    for a in data["areas"]:
        out.append(f"| {BT}{a['id']}{BT} | {a['name']} | {a['risk']} | {a['default']} |")
    out.append("")
    for a in data["areas"]:
        rules = ", ".join(BT + g + BT for g in a["guard_rules"])
        out += [f"## {a['id']} · {a['name']}", "",
                f"- 风险：**{a['risk']}**　建议默认策略：**{a['default']}**",
                f"- 命令提醒规则：{rules}",
                "", "**现在能做**", ""]
        out += [f"- {x}" for x in a["can_do"]]
        out += ["", "**常见事故**", ""]
        out += [f"- {x}" for x in a["typical_failures"]]
        out += ["", "**判断时必问**", ""]
        out += [f"- {x}" for x in a["must_check"]]
        out.append("")
    return "\n".join(out)


def render_rules() -> str:
    guard = load("guard-rules.json")["rules"]
    ind = load("denylist.json")["indicators"]
    out = ["# 规则目录", "",
           "由 " + BT + "tools/gen_docs.py" + BT + " 从 " + BT + "data/*.json" + BT + " 生成，请勿手改。", "",
           "这里只有两类数据，都**不参与判断**：", "",
           f"- 命令提醒规则 {len(guard)} 条：" + BT + "awks guard" + BT + " 用它们给命令打提醒级别，不拦截。",
           f"- 公开报告中的失陷指标 {len(ind)} 条：判断时对照，命中不等于确认恶意。",
           "", "## 命令提醒规则", "", "| 规则 | 提醒级别 | 原因 | 分类 |", "|---|---|---|---|"]
    for g in guard:
        out.append(f"| {BT}{g['id']}{BT} | {g['action']} | {g['reason']} | {g['category']} |")
    out += ["", "## 失陷指标（来自公开报告）", "", "| 类型 | 值 | 事件 | 来源 |", "|---|---|---|---|"]
    for i in ind:
        out.append(f"| {i['type']} | {BT}{i['value']}{BT} | {i.get('campaign', '')} | {i.get('source', '')} |")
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
