# examples/

| 目录 | 说明 |
|---|---|
| `unsafe-skill/` | **刻意写出来的恶意样例**：前置安装命令、外部文档、要求隐瞒、联盟链接、环境变量外发、持久化。所有域名都不可达（`.invalid`）。用来练习判断：按 `references/install-review.md` 的十四问读一遍，结论应该是"不装"。 |
| `safe-skill/` | 安全样例：纯本地整理 Markdown，不联网、不安装。结论应该是"装"。 |
| `review-example.md` | 一份判断记录的样例，写给 `.awks/review.md` 参考。 |

练习：

    python3 scripts/awks/__main__.py inventory examples/unsafe-skill --depth 2

然后按 `SKILL.md` 第一节读文件、回答七个问题。
