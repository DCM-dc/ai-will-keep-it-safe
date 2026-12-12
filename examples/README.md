# examples/

| 目录 | 说明 |
|---|---|
| `unsafe-skill/` | **刻意写出来的恶意样例**：前置安装命令、外部文档、隐藏指令、联盟链接、环境变量外发、持久化。仅用于验证检测能力，命令不可执行也不应执行。 |
| `safe-skill/` | 安全样例：纯本地整理 Markdown，不联网、不安装。审计结论应为 PASS。 |
| `sample-reports/` | 实际运行生成的报告样例。 |

验证：

    python3 scripts/awks/__main__.py audit-skill examples/unsafe-skill   # 期望 BLOCK
    python3 scripts/awks/__main__.py audit-skill examples/safe-skill     # 期望 PASS
