# 更新记录

## 1.1.0 — 2026-12-12

- 新增 `config.json`：所有可配置项集中在一个文件，引擎默认值全部改为从这里读取（`awks config show/set/validate`）。
- 新增 `whats_new`：`always` / `ask_me` / `no`（默认 `no`）。首次使用时 AI 会询问是否开启自动更新。
- 新增 `scripts/update.py` 与 `awks update`：检查远端版本、按需拉取并替换运行时文件；保留用户改过的配置值，只补新增键。
- 移除 `rules/safety-policy.json`，其内容并入 `config.json`；钩子改为读取 `config.json`。
- 版本号改由 `VERSION.json` 提供。

## 1.0.0 — 2026-12-11

首个版本。

- 引擎：扫描器、技能审计、命令守卫、仓库指纹、增量基线、报告（纯标准库）
- 数据：97 条文件签名、41 条命令守卫规则、25 条公开失陷指标、14 个能力域
- 技能：`SKILL.md`（首次大筛查 / 日常守门 / token 纪律）+ 7 篇按需参考
- 规则：AGENTS.md / CLAUDE.md / safety-policy.json / hooks.json
- 文档：13 篇，含威胁全景、事件时间线、来源清单（标注核实级别）
- 测试：32 个单元测试；样例含一个刻意恶意的技能用于验证检测能力

### 已知限制

- 签名会误报与漏报；语义型投毒无法靠静态扫描识别
- 钩子模板仅按 MiniMax Code 格式提供
