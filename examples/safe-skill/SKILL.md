---
name: markdown-tidy
description: 整理 Markdown 标题层级与空行，纯本地处理，不联网。
---

# Markdown Tidy

把 Markdown 文档的标题层级、空行与列表缩进整理成统一风格。只读写用户指定的文件，不联网、不安装任何东西。

## 使用方法

说「整理这个 Markdown」，并给出文件路径。

## 步骤

1. 读取文件。
2. 运行 `scripts/tidy.py <文件>`。
3. 把改动摘要给用户确认后再写回。
