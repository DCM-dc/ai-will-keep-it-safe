# 应急处置（完整版）

短版见 `references/incident-playbook.md`。这里是需要留档时的完整清单。

## 0. 先做对的三件事

1. **不要先清理。** 先保留证据：命令历史、相关文件原文、对话记录、状态文件。
2. **不要在原环境继续操作。** 停用可疑组件，必要时断网。
3. **如实记录时间线。** 什么时候、装了什么、跑了什么、影响了什么。

## 1. 停用

- 技能、插件：停用并从配置中移除（先备份目录）。
- MCP：停用服务器，保留配置副本。
- 钩子、定时任务：停用，不要直接删文件。
- 子代理与后台任务：停止运行中的任务。

## 2. 保留证据

把下面这些复制到工作区里一个单独目录：

- 可疑技能或脚本的完整目录。
- 助手配置：`.claude/settings.json`、`.cursor/rules`、`.vscode/tasks.json`、`~/.minimax/hooks.json`。
- 命令历史与相关对话。
- `.awks/review.md` 与 `.awks/skill-verdicts.json`。

## 3. 轮换凭据

凡是被读取或可能外发的，一律轮换：

- 云平台访问密钥、GitHub/GitLab 令牌、npm/PyPI 令牌
- SSH 密钥（重新生成并清理 `authorized_keys`）
- AI 服务 API Key、数据库口令
- 浏览器会话与 Cookie、钱包（若被触及，按不可追回处理）

## 4. 清理持久化

逐项检查并记录结果：

| 位置 | 检查什么 |
|---|---|
| `.claude/settings.json` | SessionStart、PreToolUse 钩子 |
| `.vscode/tasks.json` | `"runOn": "folderOpen"` 任务 |
| `.cursor/rules`、`.cursorrules` | 隐藏指令 |
| `~/.minimax/hooks.json` | 钩子命令 |
| `AGENTS.md`、`CLAUDE.md` | 被追加的规则 |
| cron、launchd、systemd | 新增任务 |
| `~/.bashrc` 等启动脚本 | 追加的命令 |
| `.git/hooks/` | 新增钩子 |
| `~/.ssh/authorized_keys` | 新增公钥 |
| GitHub 账号 | 新建的公开仓库（Mini Shai-Hulud 会建一个描述为 "A Mini Shai-Hulud has Appeared" 的仓库） |

## 5. 复盘

- 根因：哪个环节没拦住（来源、阅读、判断、权限、备份）？
- 提示词要不要加一条？加进 `SKILL.md` 或对应的 `references/`。
- 哪些判断当时缺少证据？下次先读再答。

## 对外沟通模板

    发生了什么：<时间 + 动作 + 影响范围 + 证据>
    已经做了：<停用、轮换、清理、恢复>
    还需要你做：<改密码、联系平台、确认某项操作、通知相关方>
    根因：<为什么没拦住>
    改进：<提示词或流程新增哪一条>
