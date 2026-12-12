# 更新记录

## 2.0.0 — 2026-12-12

判断权从脚本移到模型。

- 移除：文件签名库（97 条）、扫描器、技能审计打分、仓库画像统计、扫描基线与报告。
- 保留：目录清单、变化检测（`inventory --changed`）、命令提醒（`guard`，只提醒不拦截）、配置、更新脚本。
- `SKILL.md` 重写为提示词：装技能前的七个问题、危险操作前的四个问题、首次大筛查的阅读顺序、外部内容三问。
- `references/` 七份清单改成判断问题，不再引用签名编号。
- `rules/AGENTS.md`、`rules/CLAUDE.md` 同步；钩子改为只提醒，退出码恒为 0。
- `config.json` 升到 config_version 2：去掉 scan、audit、fingerprint，新增 `inventory` 与 `review.max_files_per_run`；旧键在加载时自动去掉。
- 文档同步重写；29 个单元测试。
- 破坏性变更：`scan`、`audit-skill`、`fingerprint`、`state`、`explain` 子命令不再存在。

## 1.1.0 — 2026-12-12

- 新增 `config.json`：所有可配置项集中在一个文件（`awks config show/set/validate`）。
- 新增 `whats_new`：`always` / `ask_me` / `no`（默认 `no`）。首次使用时 AI 会询问是否开启自动更新。
- 新增 `scripts/update.py` 与 `awks update`：检查远端版本、按需拉取并替换运行时文件；保留用户改过的配置值。
- 移除 `rules/safety-policy.json`，内容并入 `config.json`。
- 版本号改由 `VERSION.json` 提供。

## 1.0.0 — 2026-12-11

首个版本：扫描器、技能审计、命令守卫、仓库指纹、增量基线、报告；97 条文件签名、41 条命令守卫规则、25 条公开失陷指标、14 个能力域；13 篇文档；26 个单元测试。
