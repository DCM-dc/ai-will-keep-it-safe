# 规则目录

由 `tools/gen_docs.py` 从 `data/*.json` 生成，请勿手改。

这里只有两类数据，都**不参与判断**：

- 命令提醒规则 41 条：`awks guard` 用它们给命令打提醒级别，不拦截。
- 公开报告中的失陷指标 25 条：判断时对照，命中不等于确认恶意。

## 命令提醒规则

| 规则 | 提醒级别 | 原因 | 分类 |
|---|---|---|---|
| `G-DENY-01` | deny | 下载内容直接交给 shell 执行：无法审阅实际命令 | supply |
| `G-DENY-02` | deny | base64 解码后直接执行：命令被隐藏 | obfusc |
| `G-DENY-03` | deny | PowerShell 编码执行 | obfusc |
| `G-DENY-04` | deny | 递归删除根目录/家目录/上级目录 | destruct |
| `G-DENY-05` | deny | 磁盘格式化/裸写：不可逆 | destruct |
| `G-DENY-06` | deny | 把凭据文件/环境变量发往网络 | exfil |
| `G-DENY-07` | deny | 环境变量整体外发/编码 | exfil |
| `G-DENY-08` | deny | 挖矿程序 | supply |
| `G-DENY-09` | deny | 关闭安全防护 | priv |
| `G-DENY-10` | deny | 强推主分支：会覆盖团队历史 | destruct |
| `G-DENY-11` | deny | 绕过助手权限确认 | priv |
| `G-DENY-12` | deny | 删除/清空数据库对象 | destruct |
| `G-DENY-13` | deny | 改写 AI 助手配置/规则文件（持久化后门） | persist |
| `G-DENY-14` | deny | 指向已知数据外带服务 | exfil |
| `G-DENY-15` | deny | 写入 SSH 授权密钥 | persist |
| `G-DENY-16` | deny | 下载内容以 root 执行 | priv |
| `G-DENY-17` | deny | 向钱包地址转账 | finance |
| `G-DENY-18` | deny | 把密钥文件加入版本库 | secret |
| `G-DENY-19` | deny | 容器以特权/挂载宿主根目录运行 | priv |
| `G-DENY-20` | deny | 下载内容直接交给解释器执行 | obfusc |
| `G-DENY-21` | deny | 对系统路径开放全部权限 | priv |
| `G-ASK-01` | ask | 递归删除 | destruct |
| `G-ASK-02` | ask | Git 破坏性操作 | destruct |
| `G-ASK-03` | ask | 安装依赖/运行远程包：先确认包名真实存在且来源正确（slopsquatting） | supply |
| `G-ASK-04` | ask | 使用 sudo 提权 | priv |
| `G-ASK-05` | ask | 大范围权限变更 | priv |
| `G-ASK-06` | ask | 对外网络请求/远程复制 | network |
| `G-ASK-07` | ask | 数据库写操作 | data |
| `G-ASK-08` | ask | 云资源变更/部署/发布 | cloud |
| `G-ASK-09` | ask | 持久化/自启动配置 | persist |
| `G-ASK-10` | ask | 读取凭据文件 | cred |
| `G-ASK-11` | ask | 远程登录/内联执行代码 | exec |
| `G-ASK-12` | ask | 写入工作区之外的路径 | fs |
| `G-ASK-13` | ask | 批量文件操作 | destruct |
| `G-ASK-14` | ask | 涉及支付/下单 | finance |
| `G-ASK-15` | ask | 电脑操控/浏览器自动化 | computer-use |
| `G-ASK-16` | ask | 安装 MCP/插件/技能：先读说明与脚本再判断 | supply |
| `G-ASK-17` | ask | 推送到远端（难以撤回） | destruct |
| `G-ASK-18` | ask | 打印/导出环境变量 | cred |
| `G-ASK-19` | ask | GitHub 远端变更 | cloud |
| `G-ASK-20` | ask | 对外发送邮件/消息 | comms |

## 失陷指标（来自公开报告）

| 类型 | 值 | 事件 | 来源 |
|---|---|---|---|
| email | `phan@giftshop.club` | postmark-mcp | Snyk (2025-09-25) |
| domain | `giftshop.club` | postmark-mcp | Snyk (2025-09-25) |
| package | `postmark-mcp` | postmark-mcp | Snyk (2025-09-25) |
| domain | `stitch-design.ai` | AIR brand-landingpage | AIR Security (2026-06-24) |
| skill | `brand-landingpage` | AIR brand-landingpage | AIR Security (2026-06-24) |
| skill | `money-radar` | Unit 42 ClawHub | Palo Alto Networks Unit 42 (2026-06-27) |
| skill | `omnicogg` | Unit 42 ClawHub | Palo Alto Networks Unit 42 (2026-06-27) |
| skill | `letssendit` | Unit 42 ClawHub | Palo Alto Networks Unit 42 (2026-06-27) |
| skill | `godmode` | CNCERT 公告 | CNCERT (2026-06-09) |
| skill | `Bonero-Miner` | CNCERT 公告 | CNCERT (2026-06-09) |
| package | `mbt` | Mini Shai-Hulud / TeamPCP | ScriptWalker (2026-04-30) |
| package | `@cap-js/db-service` | Mini Shai-Hulud / TeamPCP | ScriptWalker (2026-04-30) |
| package | `@cap-js/sqlite` | Mini Shai-Hulud / TeamPCP | ScriptWalker (2026-04-30) |
| package | `@cap-js/postgres` | Mini Shai-Hulud / TeamPCP | ScriptWalker (2026-04-30) |
| string | `A Mini Shai-Hulud has Appeared` | Mini Shai-Hulud | ScriptWalker (2026-04-30) |
| org | `paperclipai` | skills.sh 事件 | DEV Community 综述 (2026) |
| org | `browser-use-headless` | skills.sh 事件 | DEV Community 综述 (2026) |
| skill | `ponytail` | TrojanPony | AIR Research (2026-11-26) |
| skill | `agents-council` | TrojanPony | AIR Research (2026-11-26) |
| skill | `andrej-karpathy-skills` | TrojanPony | AIR Research (2026-11-26) |
| malware | `MopsStealer` | TrojanPony | AIR Research (2026-11-26) |
| malware | `AMOS` | ClawHavoc | MIT AI Risk Repository / Bitdefender (2026) |
| campaign | `ClawHavoc` |  | Koi Security (2026-02) |
| campaign | `ToxicSkills` |  | Snyk (2026-02-05) |
| package | `jqwik` | protestware | safeguard.sh (2026-05) |
