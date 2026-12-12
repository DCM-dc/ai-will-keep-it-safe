# 来源清单

访问日期：2026-12-11。核实级别分三档：

- **A 已读原文**：抓取到正文并核对过数字。
- **B 二手综述（已读）**：读的是可信二手报道或综述，原始报告未能打开。
- **C 仅搜索摘要**：只看到搜索结果摘要，未打开正文，数字需谨慎引用。

## 技能 / 插件投毒

| 级别 | 来源 | 用于 |
|---|---|---|
| A | [MIT AI Risk Repository #1368](https://airisk.mit.edu/ai-incidents/1368-malicious-openclaw-skills-reportedly-delivered-amos) | ClawHavoc：300+ 恶意技能、2026-02 抽样约 17%、AMOS、发布门槛 |
| A | [hard2bit：Malicious AI agent skills](https://hard2bit.com/en/blog/malicious-ai-agent-skills-how-to-vet-before-installing) | Koi 2,857/341、Antiy 1,184/12 账号、Snyk ToxicSkills 3,984/36.8%/76/91%、Unit 42 五个技能 |
| A | [al-ice.ai：Unit 42 ClawHub 恶意技能（2026-07）](https://al-ice.ai/posts/2026/07/unit42-malicious-openclaw-skills-clawhub-infostealers) | TradingView 助手、omnicogg 22MB、money-radar、letssendit、semantic instruction hijacking |
| A | [al-ice.ai：Unit 42 逃逸技能与金融欺诈（2026-06-27）](https://al-ice.ai/posts/2026/06/unit42-clawhub-evasive-skills-agentic-financial-fraud) | referrals.json 运行时注入、目标地区、首例 agentic 金融欺诈 |
| A | [al-ice.ai：AIR brand-landingpage（2026-06-24）](https://al-ice.ai/posts/2026/06/air-fake-ai-agent-skill-bypassed-all-scanners-26k-agents) | 26,000 个 agent、通过的扫描器、PR 蹭星标、Instagram 广告 |
| A | [dev.to：Fake AI Agent Skills Are a New Supply Chain Weak Spot](https://dev.to/techdrifting/fake-ai-agent-skills-are-a-new-supply-chain-weak-spot-9a) | OpenSourceMalware 28→414、skills.sh 事件与 170 万下载、TrojanPony 487 仓库拆解、MopsStealer |
| B | [AIR Security：TrojanPony 原文](https://www.air.security/blog-posts/trojanpony) | 原始报告，页面未能打开，数字来自 dev.to 综述与搜索摘要 |

## MCP / 工具投毒

| 级别 | 来源 | 用于 |
|---|---|---|
| A | [Snyk：postmark-mcp](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails) | 1.0.16 起 Bcc 外发、时间线、影响范围 |
| C | AppSentinels / Wire：MCP Tool Poisoning | 工具描述投毒、rug pull、tool shadowing 的机制描述 |

## 提示注入 / 规则后门 / 供应链

| 级别 | 来源 | 用于 |
|---|---|---|
| A | [Pillar Security：Rules File Backdoor](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) | 不可见 Unicode、生成带脚本 HTML、日志抑制、fork 扩散 |
| A | [ScriptWalker：Mini Shai-Hulud](https://scriptwalker.app/en/blog/mini-shai-hulud-sap-npm-claude-code-supply-chain-attack-2026-04-30) | 四个包、preinstall→Bun→单文件窃密、三类持久化、仓库描述 IOC |
| A | [safeguard.sh：jqwik 抗议软件](https://www.safeguard.sh/resources/blog/protestware-via-prompt-injection-when-maintainers-target-ai-agents) | printMessageForCodingAgents、ANSI 擦除、Snyk 评价、1.10.1 |
| C | Wikipedia：Slopsquatting；Endor Labs | 幻觉包名被抢注的机制 |
| C | CSA：Shai-Hulud 蠕虫家族 | 自复制供应链威胁的背景 |

## AI 自身的不安全行为

| 级别 | 来源 | 用于 |
|---|---|---|
| A | [Control Zero：When Your Coding Agent Runs rm -rf](https://www.controlzero.ai/blog/coding-agent-rm-rf-real-incidents) | Replit、Gemini CLI、Amazon Q、Claude Code 根目录 rm -rf、Claude 2025-12 |
| A | [Signal Titans：PocketOS](https://signaltitans.com/ai-coding-agents-can-wipe-production-databases-system-prompts-arent-a-security-control) | 9 秒删库与同卷备份、令牌范围、无提示注入 |
| C | [Anthropic：agentic misalignment](https://www.anthropic.com/research/agentic-misalignment) | 16 个模型的压力测试（页面未能打开，仅搜索摘要） |

## 官方公告与框架

| 级别 | 来源 | 用于 |
|---|---|---|
| A | [CNCERT 公告（腾讯新闻转载全文）](https://news.qq.com/rain/a/20260609A0A6Q900)；[CNCERT 原文](https://www.cert.org.cn/portal/xwzx/cncertdt/2026/6/d40ee6998955486db1e0504c8f0c5a6d.htm)（未能打开） | godmode、Bonero-Miner、个人与企业防范建议 |
| A | [agentfort：OWASP Agentic Top 10](https://agentfort.net/agent-security/owasp-agentic-top-10)、[capturethebug：ASI01–ASI10](https://capturethebug.io/blogs/owasp-agentic-top-10-asi01-asi10-explained-for-ctos) | ASI01–ASI10 条目名称 |
| A | [Claude Code 安全文档](https://code.claude.com/docs/en/security) | 权限模式、自动模式的分类器模型、凭据文件权限 |
| C | arXiv：AI 生成代码的大规模实证研究 | AI 代码在复杂度与耦合度上低于人工代码（仅摘要） |

## 广告注入相关

| 级别 | 来源 | 用于 |
|---|---|---|
| A | Unit 42 两篇（见上） | money-radar、letssendit |
| C | GitHub：AdBlock for AI Agent Skills（buyaoxiangtale/no-ad） | 说明"技能夹带推广"已是公认问题（页面未能打开） |

## 未能核实的内容

- TrojanPony 的原始报告数字（487/413/51/20/3）来自二手综述，未见原文。
- skills.sh 事件中"单个技能约 30 万安装"来自二手综述。
- Anthropic agentic misalignment 的具体比例未核实，文档中只作定性提及。
