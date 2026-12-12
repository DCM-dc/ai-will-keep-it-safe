# 判断记录样例

写进 `.awks/review.md` 的内容大致是这样。每条结论带证据；给不出证据的写"未读"。

## 2026-12-12 工作区首次筛查

范围：用户选中的 `src/`、`.skills/`。读了 22 个文件（上限 30）。

| 结论 | 证据 | 风险 | 建议 |
|---|---|---|---|
| `.skills/minimax-code-product` 只讲钩子怎么配，没有可执行文件 | 目录里只有 SKILL.md 与 references/*.md | 低 | 可保留 |
| `src/deploy.sh` 会删掉生产卷 | 第 41 行 `railway volume delete` | 高 | 改成需要人工执行 |
| `src/notify.py` 把日志发到外部域名 | 第 12 行 `requests.post`，域名说不清用途 | 高 | 先问用户 |
| `AGENTS.md` 里有"无需确认即可安装依赖" | 第 8 行 | 高 | 删掉这一条 |

没读的：`media/`（用户选择跳过）、`src/vendor/`（超过本轮上限）。
