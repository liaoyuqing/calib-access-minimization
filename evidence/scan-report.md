# 校准产物敏感数据扫描报告

- 扫描对象：samples/injected
- 开始时间：2026-12-05T03:20:49.797947+00:00
- 结束时间：2026-12-05T03:20:49.800947+00:00
- 扫描文件：3 个
- 命中：10 条（high 10 条）

## 结论

**报警**：发现 10 条敏感数据命中，产物在对外交付前必须处理并重跑。

## 扫描范围

| 文件 | 格式 | 大小(字节) | 文本单元 |
| --- | --- | ---: | ---: |
| samples/injected/leads.csv | csv | 317 | 12 |
| samples/injected/notes.html | html | 473 | 6 |
| samples/injected/records.json | json | 408 | 10 |

## 命中明细

| 文件 | 位置 | 类型 | 级别 | 脱敏样本 | 说明 |
| --- | --- | --- | --- | --- | --- |
| samples/injected/leads.csv | row 2 col contact_text | 手机号 | high | 138****78 | 11 位手机号格式 |
| samples/injected/leads.csv | row 2 col contact_text | 邮箱 | high | o***@e***.com | 电子邮件地址格式 |
| samples/injected/leads.csv | row 2 col note | 统一社会信用代码 | high | 9133**********47 | 18 位统一社会信用代码（校验位通过） |
| samples/injected/leads.csv | row 4 col contact_text | 手机号 | high | 139****11 | 11 位手机号格式 |
| samples/injected/notes.html | text#3 | 手机号 | high | 136****78 | 11 位手机号格式 |
| samples/injected/notes.html | text#4 | 邮箱 | high | f***@e***.net | 电子邮件地址格式 |
| samples/injected/notes.html | text#4 | 统一社会信用代码 | high | 9144**********1K | 18 位统一社会信用代码（校验位通过） |
| samples/injected/records.json | root.rows[0].mobile | 手机号 | high | 137****78 | 11 位手机号格式 |
| samples/injected/records.json | root.rows[0].email | 邮箱 | high | s***@e***.org | 电子邮件地址格式 |
| samples/injected/records.json | root.meta.uscc | 统一社会信用代码 | high | 9131**********21 | 18 位统一社会信用代码（校验位通过） |

## 说明

- 未提供联系人姓名哈希清单：姓名哈希匹配本次未启用（这是覆盖缺口，不等于通过）
- 样本一律脱敏：手机号与信用代码只保留首尾，邮箱遮盖本地部分，姓名只输出哈希前缀
