# 贡献指南

## 新增或修改签名

签名在 `tools/gen_data.py` 里用 Python 原始字符串编写，运行后生成 `data/signatures.json`。

    make data && make test

每条签名必须写清楚四个字段：

- `desc`：一句话说明命中了什么（给人看）
- `why`：为什么这是风险
- `fix`：建议怎么处理
- `severity`：critical / high / medium / low

正则要避免灾难性回溯：使用有界量词（如 `[^\n]{0,200}?`），不要嵌套无界量词。

## 新增守卫规则

守卫规则在同一个生成器里，字段为 `action`（deny / ask）、`reason`、`scope`（whole / segment）。新增后请在 `tests/fixtures/guard-cases.json` 里补测试用例。

## 报告误报

用 Issue 模板"误报报告"，附上：规则 ID、文件类型、命中片段（脱敏）、为什么是误报。

## 报告漏报

用 Issue 模板"安全报告"。**不要在公开 issue 里贴可利用的载荷**——先开 issue 说明现象，我们会提供安全联系方式。

## 文档

- `docs/capability-matrix.md` 与 `docs/rule-catalog.md` 由 `make docs` 生成，不要手改。
- 引用外部数字时，在 `docs/research-sources.md` 标注核实级别（A/B/C）与访问日期。

## 提交前

    make data docs test scan
