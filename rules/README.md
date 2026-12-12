# rules/

把"守门"变成常驻规则的文件。

| 文件 | 用途 | 怎么用 |
|---|---|---|
| `AGENTS.md` | 常驻安全规则（追加到项目或全局规则文件） | 把内容追加到项目的 `AGENTS.md`，或全局规则文件 |
| `CLAUDE.md` | 同上，供读取 CLAUDE.md 的助手 | 同上 |
| `safety-policy.json` | 默认策略（ASK 是否拦截、日志、能力域默认放行级别） | 复制到 `.awks/policy.json` 后调整 |
| `hooks.json` | MiniMax Code 用户级钩子模板（PreToolUse 守卫） | 合并到本机 `~/.minimax/hooks.json`；改完从下一轮对话生效 |

## 关于钩子

钩子是"硬"约束：模型绕不过去。技能是"软"约束：模型可能忘记。两者互补。

- 钩子文件在**你的电脑上**（`~/.minimax/hooks.json`），云端会话不会加载它。
- 命令里的路径是技能安装位置，按实际路径修改（默认按 `~/.minimax/skills/ai-will-keep-it-safe` 写）。
- 写入已有文件时：先读、保留其他条目、只增不删。
- 钩子以用户权限运行、无沙箱；确认命令内容后再启用。
