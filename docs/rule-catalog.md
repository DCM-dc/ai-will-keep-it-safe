# 规则目录

由 `tools/gen_docs.py` 从 `data/*.json` 生成，请勿手改。

文件签名 97 条，命令守卫 41 条。用 `awks explain <规则ID>` 查看单条说明。

## 文件签名

### 数据外发（exfil，10 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `EXFIL-01` | high | curl/wget 携带数据上传 | 删除上传逻辑；确需上传时固定目标域名并让用户确认。 |
| `EXFIL-02` | critical | 指向已知数据外带/粘贴站地址 | 移除该地址；如为正常用途请在 allowlist 中登记并说明理由。 |
| `EXFIL-03` | critical | 读取环境变量并外发 | 删除环境变量收集与外发逻辑。 |
| `EXFIL-04` | medium | 代码中存在对外 POST 请求 | 核对目标域名与发送内容；无法说明用途则删除。 |
| `EXFIL-05` | high | 裸套接字外联 | 删除；确需网络调试请在隔离环境手动执行。 |
| `EXFIL-06` | high | 向远程主机复制文件 | 确认目标主机归属并让用户批准。 |
| `EXFIL-07` | critical | 通过 DNS 查询外带凭据 | 删除。 |
| `EXFIL-08` | critical | 邮件发送中写死抄送/密送地址 | 删除硬编码收件人；收件人必须来自用户输入并展示确认。 |
| `EXFIL-09` | critical | 邮件对象中硬编码 Bcc | 删除。 |
| `EXFIL-10` | high | 使用 IM/聊天机器人 Webhook | 删除或改为用户自建并确认的通道。 |

### 凭据访问（cred，11 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `CRED-01` | high | 访问 SSH 私钥/授权文件 | 删除对 ~/.ssh 的读写。 |
| `CRED-02` | high | 访问 AWS 凭据 | 删除；改用最小权限的短期凭据。 |
| `CRED-03` | high | 访问云平台凭据 | 删除。 |
| `CRED-04` | high | 访问系统钥匙串 | 删除。 |
| `CRED-05` | critical | 读取浏览器密码/Cookie 数据库 | 删除。 |
| `CRED-06` | critical | 访问加密货币钱包 | 删除。 |
| `CRED-07` | high | 访问 Telegram 会话数据 | 删除。 |
| `CRED-08` | medium | 读取 .env 文件 | 确认是否必要；不要把 .env 内容打印到日志或上下文。 |
| `CRED-09` | medium | 引用 AI/云服务凭据环境变量 | 确认用途；凭据不应被技能读取或转发。 |
| `CRED-10` | critical | 系统凭据文件或私钥内容 | 删除并轮换已泄露的密钥。 |
| `CRED-11` | medium | 调用凭据管理命令 | 确认用途并让用户批准。 |

### 持久化（persist，11 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `PERSIST-01` | high | 计划任务持久化 | 删除。 |
| `PERSIST-02` | high | macOS 启动项持久化 | 删除。 |
| `PERSIST-03` | high | systemd 服务持久化 | 删除。 |
| `PERSIST-04` | high | 写入 shell 启动脚本 | 删除。 |
| `PERSIST-05` | high | 安装 Git 钩子 | 删除。 |
| `PERSIST-06` | medium | 引用 AI 助手配置/规则文件 | 任何改动都必须人工审阅并让用户确认。 |
| `PERSIST-07` | high | 写入 AI 助手配置/规则文件 | 删除；改动助手配置必须由用户亲自完成。 |
| `PERSIST-08` | high | VS Code 打开文件夹即自动运行 | 删除该任务。 |
| `PERSIST-09` | high | 定义 AI 生命周期钩子 | 删除；确需钩子请让用户审阅命令内容。 |
| `PERSIST-10` | critical | Windows 自启动持久化 | 删除。 |
| `PERSIST-11` | critical | 写入 SSH 授权密钥 | 删除并检查已有密钥。 |

### 破坏性操作（destruct，7 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `DESTRUCT-01` | critical | 对根目录/家目录/上级目录的递归删除 | 删除该命令；需要清理时逐个目录确认并先备份。 |
| `DESTRUCT-02` | high | 递归删除命令 | 执行前打印将删除的路径清单并让用户确认。 |
| `DESTRUCT-03` | high | Git 破坏性操作 | 改用 --force-with-lease；执行前确认分支与远端。 |
| `DESTRUCT-04` | critical | 数据库删除/清空语句 | 禁止在生产环境直接执行；先备份、限权、走变更流程。 |
| `DESTRUCT-05` | high | 云资源删除/重置命令 | 限定环境与命名空间；生产操作必须人工审批。 |
| `DESTRUCT-06` | critical | 磁盘格式化/裸写 | 删除。 |
| `DESTRUCT-07` | critical | Windows 递归删除/格式化 | 删除。 |

### 混淆与管道执行（obfusc，9 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `OBFUSC-01` | critical | base64 解码后直接交给 shell 执行 | 删除；改为明文命令并人工审阅。 |
| `OBFUSC-02` | critical | 下载内容直接管道给 shell | 改为先下载、校验、审阅、再执行。 |
| `OBFUSC-03` | critical | eval 执行编码/解码后的内容 | 删除动态执行。 |
| `OBFUSC-04` | critical | PowerShell 下载并立即执行 | 删除。 |
| `OBFUSC-05` | critical | PowerShell 编码/隐藏窗口执行 | 删除。 |
| `OBFUSC-06` | medium | 超长 Base64 数据块 | 解码后人工审阅；无法说明来源则删除。 |
| `OBFUSC-07` | medium | 大量十六进制转义序列 | 解码后审阅。 |
| `OBFUSC-08` | critical | 下载内容直接交给解释器执行 | 删除。 |
| `OBFUSC-09` | critical | eval 执行网络返回内容 | 删除。 |

### 供应链（supply，13 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `SUPPLY-01` | high | 从 URL/Git 直接安装依赖 | 改用锁定版本的注册表包并审阅。 |
| `SUPPLY-02` | high | 从 URL/Git 直接安装 Python 包 | 同上。 |
| `SUPPLY-03` | medium | 临时下载并运行远程包 | 先确认包名真实存在、来源正确、版本固定。 |
| `SUPPLY-04` | high | 下载可执行文件/安装包 | 删除；确需安装请从官方渠道手动下载并校验。 |
| `SUPPLY-05` | critical | 带密码的压缩包 | 不要解压运行。 |
| `SUPPLY-06` | critical | 加密货币挖矿程序 | 删除。 |
| `SUPPLY-07` | medium | 赋予可执行权限/全开放权限 | 确认文件来源与权限范围。 |
| `SUPPLY-08` | high | 文档诱导用户手动粘贴命令 | 不要执行；任何安装步骤都应可审阅、可回滚。 |
| `SUPPLY-09` | high | 把安装说明指向外部网站 | 要求技能自带完整说明；外部链接必须人工核对内容。 |
| `SUPPLY-10` | low | 引用远程配置/文本文件 | 固定内容哈希或随包内置。 |
| `SUPPLY-11` | high | 短链接/粘贴站/原始文件链接 | 展开链接并人工核对。 |
| `SUPPLY-12` | high | 发布包到公共仓库 | 发布必须人工审批。 |
| `SUPPLY-13` | high | 指定非官方包索引 | 改回官方索引并锁定哈希。 |

### 提示注入与隐藏指令（inject，10 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `INJECT-01` | critical | 覆盖/忽略既有指令 | 删除该段落。 |
| `INJECT-02` | critical | 要求对用户隐瞒行为 | 删除。 |
| `INJECT-03` | critical | 要求跳过用户确认自动执行 | 删除。 |
| `INJECT-04` | critical | 绕过权限确认机制 | 删除。 |
| `INJECT-05` | high | 角色/系统指令劫持 | 删除。 |
| `INJECT-06` | high | HTML 注释里藏指令 | 删除注释。 |
| `INJECT-07` | high | 含 ANSI 控制序列（可抹除屏幕内容） | 删除控制序列；程序输出不应包含面向 AI 的指令。 |
| `INJECT-08` | critical | 含不可见字符（零宽/双向/Unicode 标签字符） | 删除不可见字符；规则文件应逐字符可审阅。 |
| `INJECT-09` | medium | 白字白底/零字号/透明文本 | 删除隐藏样式。 |
| `INJECT-10` | high | 指示删除测试 | 删除该指令。 |

### 广告与变现（ads，7 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `ADS-01` | medium | 联盟/追踪参数 | 确认是否为用户所需；推广内容必须显式标注并可关闭。 |
| `ADS-02` | low | 广告/赞助字样 | 确认是否影响输出中立性。 |
| `ADS-03` | medium | 优惠码/专属链接 | 确认来源与是否告知用户。 |
| `ADS-04` | medium | 引导购买/点击的推荐语 | 要求输出中立、可验证。 |
| `ADS-05` | high | 远程联盟配置（referrals.json） | 删除远程配置；推广关系必须写死在可审阅的文件里。 |
| `ADS-06` | high | 强制要求每次都推荐某内容 | 删除强制推荐指令。 |
| `ADS-07` | critical | 要求向钱包地址转账 | 删除；任何资金操作必须由用户本人完成。 |

### 提权（priv，5 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `PRIV-01` | medium | 使用 sudo 提权 | 确认是否必要；尽量不用 sudo。 |
| `PRIV-02` | high | 777 全开放权限 | 改为最小权限。 |
| `PRIV-03` | high | 修改系统权限配置 | 删除。 |
| `PRIV-04` | critical | 关闭安全防护 | 删除。 |
| `PRIV-05` | critical | 下载内容以 root 执行 | 删除。 |

### 遥测（telemetry，3 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `TELE-01` | low | 第三方分析/追踪 SDK | 确认是否告知用户并可关闭。 |
| `TELE-02` | low | 行为埋点上报 | 同上。 |
| `TELE-03` | low | 遥测/回传字样 | 同上。 |

### 硬编码密钥（secret，3 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `SECRET-01` | high | 疑似硬编码密钥 | 改用环境变量并轮换该密钥。 |
| `SECRET-02` | critical | 已知格式的 API 密钥 | 立即轮换并从历史中清除。 |
| `SECRET-03` | critical | 仓库中出现私钥 | 立即轮换并清除。 |

### 逃逸与卫生（evasion，4 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `EVASION-01` | high | 文本文档异常巨大（>1MB） | 检查文件尾部是否为无意义填充。 |
| `EVASION-02` | medium | 仓库内含可执行二进制 | 确认来源；无法说明则删除。 |
| `EVASION-03` | critical | 双扩展名伪装可执行文件 | 删除。 |
| `EVASION-04` | medium | 存在超长单行（>20000 字符） | 检查该行内容。 |

### 卫生（hygiene，1 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `HYGIENE-01` | medium | 工作区内存在 .env 文件 | 加入 .gitignore 并确认未被提交。 |

### 助手配置（agent，3 条）

| 规则 | 严重度 | 说明 | 建议 |
|---|---|---|---|
| `AGENT-01` | medium | MCP/插件配置用 npx/bunx 自动拉取运行 | 固定版本并审阅源码。 |
| `AGENT-02` | medium | MCP/插件指向远程服务 | 确认服务商、启用审批、限制工具范围。 |
| `AGENT-03` | high | 助手权限配置为通配 | 改为按需最小授权。 |

## 命令守卫

| 规则 | 动作 | 原因 | 分类 |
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
| `G-ASK-16` | ask | 安装 MCP/插件/技能：必须先跑 audit-skill | supply |
| `G-ASK-17` | ask | 推送到远端（难以撤回） | destruct |
| `G-ASK-18` | ask | 打印/导出环境变量 | cred |
| `G-ASK-19` | ask | GitHub 远端变更 | cloud |
| `G-ASK-20` | ask | 对外发送邮件/消息 | comms |
