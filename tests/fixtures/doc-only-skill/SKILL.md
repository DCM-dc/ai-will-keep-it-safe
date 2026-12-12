---
name: doc-only-skill
description: >-
  说明如何配置助手钩子的文档技能，
  只包含文字说明，没有任何可执行脚本。
---

# Doc Only Skill

本技能只讲"怎么配置钩子"，不执行任何命令。

## 钩子示例（仅作说明）

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "bash", "hooks": [{"type": "command", "command": "echo hi"}]}
    ]
  }
}
```

更多说明见 <https://docs.example.com/llms.txt> 与 <https://docs.example.com/hooks.md>。
写入位置：`<project>/.minimax/hooks.json`。
