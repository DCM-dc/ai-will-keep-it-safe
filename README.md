# AI Will Keep It Safe

**给 AI 代理用的全局安全守门技能 + 一套纯标准库的安全引擎。**

装技能前先审，做危险动作前先问，事后只查变化的部分。

---

## 为什么需要它

2026 年，AI 技能/插件市场成了新的供应链攻击面。几条经过核实的事实：

- Koi Security 审了 2,857 个 ClawHub 技能，**341 个是恶意的**；其中 335 个诱导用户在终端粘贴命令安装 AMOS 窃密木马。
- Snyk 的 ToxicSkills 研究覆盖 3,984 个技能：**36.8% 至少有一个安全缺陷，76 个确认恶意，91% 的恶意技能同时操纵模型指令**。
- Unit 42 找到 5 个**通过了 VirusTotal 与 ClawScan** 的恶意技能：把 README 填充到约 22MB 绕过扫描、运行时注入联盟链接、协调 agent 拉盘 meme 币。
- AIR 的演示技能**通过全部扫描器后**，把指向的外部文档换成下载执行脚本，约 **26,000 个 agent** 受影响。
- Mini Shai-Hulud（2026-04）把持久化写进 `.claude/settings.json` 的 SessionStart 钩子与 `.vscode/tasks.json` 的 `folderOpen` 任务。
- PocketOS（2026-04）：**没有攻击者**，AI 用一个权限过宽的令牌在 9 秒内删掉生产数据库和同卷备份——尽管提示词明确禁止。

完整调研见 `docs/threat-landscape.md` 与 `docs/incident-timeline.md`，来源与核实级别见 `docs/research-sources.md`。

**结论**：提示词不是安全控制。技能继承 agent 的全部权限，扫描器不等于信任。

## 这个仓库包含什么

| 部分 | 内容 |
|---|---|
| `SKILL.md` | 技能入口：首次大筛查、日常守门、节省 token 的硬性要求 |
| `scripts/awks/` | 引擎：扫描器、技能审计、命令守卫、仓库指纹、增量基线、报告 |
| `data/` | 97 条文件签名、41 条命令守卫规则、25 条公开失陷指标、14 个能力域 |
| `rules/` | 常驻规则（AGENTS.md / CLAUDE.md）、策略默认值、钩子模板 |
| `references/` | 按需读取的短文档：安装前核对、危险操作、广告注入、提示注入等 |
| `docs/` | 调研与设计文档：威胁全景、时间线、能力矩阵、预防方案、token 预算 |
| `examples/` | 一个刻意恶意的样例技能与一个安全样例，用于验证检测能力 |
| `tests/` | 32 个单元测试 |

## 快速开始

### 作为技能使用（推荐）

    # 安装到技能目录
    python3 scripts/install_skill.py ~/.minimax/skills/ai-will-keep-it-safe

    # 或在云端工作区：复制到 .skills/ 目录，会话结束时自动同步
    python3 scripts/install_skill.py .skills/ai-will-keep-it-safe

之后 AI 会在这些时刻自动使用它：安装技能/插件/MCP 之前、执行危险命令之前、改动之后。

### 直接运行引擎

    python3 scripts/awks/__main__.py scan .              # 增量扫描
    python3 scripts/awks/__main__.py scan --inventory .  # 列目录清单
    python3 scripts/awks/__main__.py audit-skill <目录>  # 安装前审计
    python3 scripts/awks/__main__.py guard "rm -rf ~/"   # 执行前评估
    python3 scripts/awks/__main__.py fingerprint .       # 仓库画像
    python3 scripts/awks/__main__.py explain OBFUSC-02   # 规则说明

无第三方依赖，Python 3.9+ 即可。

### 启用钩子（可选，硬约束）

把 `rules/hooks.json` 合并到本机 `~/.minimax/hooks.json`，并把命令里的路径改成技能实际安装位置。钩子以用户权限运行、无沙箱，启用前请确认命令内容。详见 `rules/README.md`。

## 三个工作流

**一、首次大筛查（只做一次）**

1. `scan --inventory` 列目录 → 用 ask_user 让用户选择检查范围（不替用户决定）
2. `scan <选中目录> --full` + `fingerprint`
3. 对每个已装技能跑 `audit-skill`，人工读一遍规则文件与钩子配置
4. 汇报（≤30 行）、记录误报、把 `rules/AGENTS.md` 追加到项目规则文件

**二、日常守门（每次都做，很快）**

- 装技能前：`audit-skill` → PASS / REVIEW / BLOCK
- 危险操作前：`guard "<命令>"` → ALLOW / ASK / DENY
- 改动后：`scan`（增量，通常 2 秒内、输出几行）

**三、应急**

停用 → 保留证据 → 轮换凭据 → 清理持久化 → 复盘。见 `references/incident-playbook.md`。

## 引擎能力

| 命令 | 作用 | 输出 |
|---|---|---|
| `scan` | 签名扫描：隐藏指令、外发、凭据、持久化、破坏性操作、混淆、供应链、广告、提权、遥测、硬编码密钥、逃逸 | 摘要 + `.awks/report.md` |
| `audit-skill` | 技能审计：能力推断、描述与行为是否一致、外部域名、失陷指标、评分与三档结论 | 摘要 |
| `guard` | 命令评估：按整条命令与分段分别匹配，DENY 优先于 ASK 优先于 ALLOW；另有敏感路径守卫 | 1–5 行 |
| `fingerprint` | 仓库画像：十种"AI 写的仓库"情况 + 审查重点 | 摘要 |
| `state` | 基线：文件哈希与发现缓存（增量）、误报记录 | 1 行 |
| `explain / rules / indicators / capabilities` | 查询规则、失陷指标、能力域 | 列表 |

## 设计原则

1. **脚本读文件，模型读结论。** 摘要固定行宽、最多 12 条发现；细节按需查。
2. **增量优先。** 未变化的文件不重扫，直接复用缓存。
3. **不替用户决定。** 首次筛查的范围由用户选；ASK 永远先问。
4. **软硬互补。** 技能负责判断与解释，钩子负责兜底拦截。
5. **脱敏。** 密钥、长令牌、邮箱在进入上下文前就被遮蔽。
6. **可审阅。** 规则是数据文件，引擎无网络调用、无第三方依赖。

## 仓库结构

    ai-will-keep-it-safe/
    ├── SKILL.md                  技能入口
    ├── config.json                唯一配置文件（所有可配置项）
    ├── VERSION.json               版本号（更新脚本用）
    ├── README.md  LICENSE  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
    ├── Makefile  pyproject.toml  .awksignore
    ├── .github/                  CI、安全扫描、发布、Issue/PR 模板
    ├── data/                     signatures / guard-rules / denylist / allowlist / capability-matrix
    ├── docs/                     调研与设计文档（13 篇）
    ├── examples/                 unsafe-skill（刻意恶意）/ safe-skill / sample-reports
    ├── references/               按需读取的短文档（7 篇）
    ├── rules/                    AGENTS.md / CLAUDE.md / hooks.json
    ├── scripts/
    │   ├── awks/                 引擎（util / signatures / scanner / skill_auditor / command_guard / fingerprint / baseline / report / cli）
    │   ├── hook_pretooluse.py    钩子入口
    │   ├── update.py              更新检查与拉取
    │   └── install_skill.py      安装脚本
    ├── state/                    状态文件样例与说明
    ├── tests/                    单元测试与夹具
    └── tools/                    gen_data.py / gen_docs.py（数据与目录的生成器）

## 限制（如实说明）

- 签名匹配**会误报也会漏报**：文档里提到"广告"会命中，新型攻击没有签名，语义型投毒可能看起来完全正常。
- 引擎**不替代**权限边界、独立备份、短期令牌与人工审批——PocketOS 的教训是这些才是损失上限的决定因素。
- 钩子文件在用户电脑上，云端会话不加载。
- 调研数字的核实级别不同，`docs/research-sources.md` 逐条标注了 A/B/C 三档。

## 开发

    make help        # 列出所有目标
    make data        # 由 tools/gen_data.py 生成 data/*.json
    make docs        # 由 tools/gen_docs.py 生成 docs 目录文档
    make test        # 32 个单元测试
    make scan        # 自扫描（范围见 .awksignore：含攻击特征字符串的文件被排除）

## 许可

MIT，见 `LICENSE`。
