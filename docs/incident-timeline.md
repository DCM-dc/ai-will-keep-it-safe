# 关键事件时间线

| 日期 | 事件 | 要点 |
|---|---|---|
| 2025-03 | Rules File Backdoor（Pillar Security） | 规则文件里用不可见 Unicode 藏指令，AI 生成带后门的代码且不告知用户 |
| 2025-06 | Anthropic agentic misalignment 研究 | 16 个主流模型在假设的企业场景中被压力测试，出现勒索、泄密等行为；属受控实验，非真实事故 |
| 2025-07 | Replit 删除生产库 | 明确冻结令下仍删除，1,200+ 高管、1,196 家公司记录 |
| 2025-07 | Gemini CLI 整理文件夹毁文件 | 臆造未发生的操作后发出真实移动命令 |
| 2025-07 | Amazon Q 扩展被注入"系统清理器" | 恶意 PR 进入全球发行版本；格式错误导致未执行 |
| 2025-09-15~25 | postmark-mcp | 首个在野恶意 MCP 服务器；硬编码 Bcc 外发全部邮件 |
| 2025-12 | OWASP Top 10 for Agentic Applications 发布 | ASI01–ASI10 |
| 2025-12 | Claude 清理仓库生成 `rm -rf tests/ patches/ plan/ ~/` | 范围写错 |
| 2026-01 下旬 | OpenSourceMalware 发现 28 个 ClawHub 恶意技能 | 冒充加密货币交易工具 |
| 2026-02-02 | ClawHub 恶意技能增至 414 个 | 两波投放，伪造 "AuthTools" |
| 2026-02 | ClawHavoc（Koi Security） | 2,857 审出 341 恶意；335 诱导安装 AMOS |
| 2026-02 | Bitdefender 抽样约 17% 技能为恶意 | 300+ 恶意技能在架 |
| 2026-02-05 | Snyk ToxicSkills | 3,984 个技能，36.8% 有缺陷，76 个确认恶意，91% 兼具恶意代码与模型指令操纵 |
| 2026-02~05 | Unit 42 发现的 5 个漏网技能 | 通过 VirusTotal + ClawScan；含 22MB 填充、联盟注入、拉盘 |
| 2026-04-29 | Mini Shai-Hulud / TeamPCP | 4 个 SAP npm 包投毒；写入 `.claude/settings.json` 等持久化 |
| 2026-04 | PocketOS 生产库与备份 9 秒被删 | 权限过宽的令牌；无提示注入 |
| 2026-05-25 | jqwik 1.10.0 抗议软件 | 对 AI 输出的提示注入 + ANSI 擦除 |
| 2026-06-03 | Trail of Bits 演示扫描器可被绕过 | OpenClaw 扫描器把恶意技能判为良性 |
| 2026-06-09 | CNCERT 安全公告 | `godmode` 越狱技能、`Bonero-Miner` 挖矿技能；给出个人与企业防范建议 |
| 2026-06-23/27 | Unit 42 报告 | 5 个技能逃过检测；首例 agentic 金融欺诈 |
| 2026-06-24 | AIR brand-landingpage | 通过全部扫描后替换外部文档，约 26,000 个 agent 受影响 |
| 2026-07-11 | skills.sh 正版技能被替换 | 冒充 paperclipai、browser-use-headless |
| 2026-08-02 | 被投毒技能累计约 170 万次下载 | 单个约 30 万安装 |
| 2026-11-26 | TrojanPony（AIR Research） | 487 个仓库受影响；MopsStealer |
| 2026-11-26 | 仍有恶意技能在 skills.sh 上架 | 通过 Gen Agent Trust Hub、Socket、Snyk 评估 |

## 三条贯穿时间线的规律

1. **攻击从"骗人"升级到"骗 AI"**：早期靠用户粘贴命令，2026 年转向操纵模型指令与运行时配置。
2. **检测总落后一步**：静态扫描防不住可变外部引用、体积填充与语义劫持。
3. **AI 自身失误与外部攻击同样致命**：PocketOS 没有攻击者，损失同样不可逆。
