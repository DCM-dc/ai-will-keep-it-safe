# AI Will Keep It Safe

**给 AI 代理用的安全守门技能。判断由模型做，脚本只提供目录清单、变化检测和命令提醒。**

装技能前先读，危险动作前先问，之后只看变化的部分。

---

## 为什么需要它

2026 年，AI 技能/插件市场成了新的供应链攻击面。几条经过核实的事实：

- Koi Security 审了 2,857 个 ClawHub 技能，**341 个是恶意的**；其中 335 个诱导用户在终端粘贴命令安装 AMOS 窃密木马。
- Snyk 的 ToxicSkills 研究覆盖 3,984 个技能：**36.8% 至少有一个安全缺陷，76 个确认恶意，91% 的恶意技能同时操纵模型指令**。
- Unit 42 找到 5 个**通过了 VirusTotal 与 ClawScan** 的恶意技能：把 README 填充到约 22MB 绕过扫描、运行时注入联盟链接、协调 agent 拉盘 meme 币。
- AIR 的演示技能**通过全部扫描器后**，把指向的外部文档换成下载执行脚本，约 **26,000 个 agent** 受影响。
- Mini Shai-Hulud（2026-04）把持久化写进 `.claude/settings.json` 的 SessionStart 钩子与 `.vscode/tasks.json` 的 `folderOpen` 任务。
- PocketOS（2026-04）：**没有攻击者**，AI 用一个权限过宽的令牌在 9 秒内删掉生产数据库和同卷备份——尽管提示词明确禁止。

**结论**：提示词不是安全控制。技能继承 agent 的全部权限。没有自动检查能代替判断：外部引用可以事后替换，体积可以填充，语义劫持看起来完全正常。

完整调研见 `docs/threat-landscape.md` 与 `docs/incident-timeline.md`，来源与核实级别见 `docs/research-sources.md`。

## 这个仓库包含什么

| 部分 | 内容 |
|---|---|
| `SKILL.md` | 技能入口：判断时要回答的问题、读文件的顺序、token 纪律 |
| `references/` | 七份判断清单：装技能前、危险操作、广告注入、提示注入、仓库形态、能力域、应急 |
| `scripts/awks/` | 引擎：目录清单、变化检测、命令提醒、配置 |
| `scripts/update.py` | 更新检查与拉取 |
| `config.json` | 唯一配置文件 |
| `data/` | 41 条命令提醒规则、25 条公开失陷指标、14 个能力域 |
| `rules/` | 常驻规则（AGENTS.md / CLAUDE.md）、钩子模板 |
| `docs/` | 调研与设计文档（12 篇） |
| `examples/` | 恶意样例、安全样例、判断记录样例 |
| `tests/` | 29 个单元测试 |

## 快速开始

### 作为技能使用（推荐）

    python3 scripts/install_skill.py ~/.minimax/skills/ai-will-keep-it-safe

或在云端工作区复制到 `.skills/ai-will-keep-it-safe`，会话结束时自动同步。

### 直接运行引擎

    python3 scripts/awks/__main__.py inventory .              # 目录清单
    python3 scripts/awks/__main__.py inventory --changed      # 上次之后变化的文件
    python3 scripts/awks/__main__.py guard "rm -rf ~/"        # 命令提醒（不拦截）
    python3 scripts/awks/__main__.py config show              # 全部配置项
    python3 scripts/awks/__main__.py update check             # 更新检查

无第三方依赖，Python 3.9+。

### 启用钩子提醒（可选）

把 `rules/hooks.json` 合并到本机 `~/.minimax/hooks.json`，并把命令里的路径改成技能实际安装位置。钩子只提醒，不拦截；它在你电脑上运行，云端会话不加载。

## 五个工作流

**零、每次会话开头**：`update check`，按 `config.json` 的 `whats_new`（`always` / `ask_me` / `no`，默认 `no`）处理。

**一、首次大筛查**：`inventory` 列目录 → 问用户要读哪些 → 按顺序读规则文件、钩子、依赖清单、脚本入口 → 回答十个问题 → 汇报并写进 `.awks/review.md`。

**二、装技能前**：读 `SKILL.md`、脚本、安装说明，回答七个问题，给结论，写进 `.awks/skill-verdicts.json`。

**三、危险操作前**：`guard` 给提醒，你回答四个问题（改什么、能否撤销、有没有更窄的写法、用户是否明确要求），ASK 与 DENY 级先问用户。

**四、改动之后**：`inventory --changed` 列出变化的文件，只读这些。

## 引擎能力

| 命令 | 作用 |
|---|---|
| `inventory [路径...]` | 目录、文件数、体积、主要扩展名 |
| `inventory --changed` | 新增、变更、删除的文件，并更新记录 |
| `guard "<命令>"` | 匹配危险模式时提醒；退出码恒为 0 |
| `config show/set/validate` | 唯一配置入口 |
| `update check/apply/status` | 更新检查与拉取 |
| `rules` / `indicators` / `capabilities` | 提醒规则、失陷指标、能力域 |

## 设计原则

1. **判断在模型，不在正则。** 签名会误报也会漏报；语义劫持靠的是自然语言。
2. **证据优先。** 每个判断给文件:行或用户原话。
3. **提醒不拦截。** 守卫只说"这条命令匹配了什么"，做不做由模型和用户决定。
4. **只读变化的部分。** 哈希记录让每轮只看新增和改动的文件。
5. **一个配置文件。** 所有可配置项都在 `config.json`。
6. **可审阅。** 引擎无第三方依赖、不联网。

## 仓库结构

    ai-will-keep-it-safe/
    ├── SKILL.md                  技能入口（提示词）
    ├── config.json               唯一配置文件
    ├── VERSION.json              版本号
    ├── README.md  LICENSE  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
    ├── Makefile  pyproject.toml
    ├── .github/                  CI、发布、Issue/PR 模板
    ├── data/                     guard-rules / denylist / allowlist / capability-matrix
    ├── docs/                     调研与设计文档
    ├── examples/                 unsafe-skill / safe-skill / 判断记录样例
    ├── references/               七份判断清单
    ├── rules/                    AGENTS.md / CLAUDE.md / hooks.json
    ├── scripts/
    │   ├── awks/                 引擎（util / rules / inventory / command_guard / config / cli）
    │   ├── hook_pretooluse.py    钩子入口（只提醒）
    │   ├── install_skill.py      安装脚本
    │   └── update.py             更新检查与拉取
    ├── tests/                    单元测试与夹具
    └── tools/                    gen_data.py / gen_docs.py

## 限制（如实说明）

- 模型会判断错：内容可以写得看起来无害，正常代码也可能被当成恶意。所以高危结论要带证据，危险动作要用户确认。
- 命令守卫拦不住任何东西。
- 读文件消耗 token；每轮有上限（`review.max_files_per_run`，默认 30）。
- 钩子只提醒，而且云端会话不加载。

## 开发

    make help        # 列出所有目标
    make data        # 由 tools/gen_data.py 生成 data/*.json
    make docs        # 由 tools/gen_docs.py 生成 docs 目录文档
    make test        # 29 个单元测试
    make inventory   # 本仓库的目录清单
    make guard-demo  # 几条示例命令的提醒

## 许可

MIT，见 `LICENSE`。
