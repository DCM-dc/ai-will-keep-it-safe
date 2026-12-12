# AWKS 安全扫描报告

- 生成时间：2026-12-12T16:10:11+0800
- 扫描范围：examples/unsafe-skill
- 文件数：0（新增 0 / 变更 0 / 未变 0 / 删除 0）
- 体积：0B，耗时 0.0s
- 结论：**CLEAN**

## 严重度分布

| 严重度 | 数量 |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 0 |

## 分类分布

| 分类 | 数量 |
|---|---|

## 重点文件

| 文件 | 发现数 | 最高严重度 |
|---|---|---|

## 详细发现

## 后续动作

1. 逐条确认 critical/high 发现是否为误报（`awks explain <RULE-ID>`）。
2. 误报用 `awks state accept <RULE-ID|路径> --note 原因` 记录，之后不再重复报告。
3. 安装任何新技能前先跑 `awks audit-skill <路径>`。
