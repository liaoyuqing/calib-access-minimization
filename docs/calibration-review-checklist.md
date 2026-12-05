# 校准链路 · 数据访问权限与数据最小化 · 审查清单

- 审查对象：会员空间平台「校准」链路（订单 2246）
- 审查日期：2026-12-05
- 审查方式：脚本与真实数据库执行，逐项留证；证据文件位于本仓库 `evidence/`，均为原始输出
- 判定口径：**已完成** = 本次在真实环境跑通并有日志；**未完成（待现场）** = 依赖客户侧资源或凭据，本次无法执行，已写明复跑命令

## 结论速览

| 审查域 | 已完成 | 未完成（待现场） | 结论 |
| --- | ---: | ---: | --- |
| ① 数据库访问权限 | 6 | 1 | 列级最小化已生效，生产库授权需在现场复跑同一脚本 |
| ② 应用权限点与职责分离 | 5 | 1 | 拦截与自批校验已生效，S2-IAM 令牌接入待联调 |
| ③ 产物存储与生命周期 | 6 | 2 | 桶/前缀、180 天、1 小时链接、审计均已在本地后端验证 |
| ④ 自动审查脚本 | 7 | 1 | 四格式扫描与报警可挂 CI，生产桶内全量对象需现场导出后扫描 |

## ① 数据库访问权限（只读角色与列级授权）

| # | 审查项 | 判定 | 证据位置 |
| --- | --- | --- | --- |
| A1 | `calib_reader` / `calib_writer` 为 `NOLOGIN` 功能角色，且 `NOSUPERUSER` / `NOINHERIT` / `NOBYPASSRLS` | 已完成 | `sql/01_roles.sql`；`evidence/07-grants-and-matrix.log` |
| A2 | `core.contacts` 对 `calib_reader` 只授 9 个白名单列的 SELECT | 已完成 | `sql/02_reader_grants.sql`；`evidence/07-grants-and-matrix.log` 权限矩阵表 |
| A3 | `name` / `uscc` / `mobile_enc` / `mobile_hash` / `name_hash` / `summary` 六列零授权，查询即 `SQLSTATE 42501` | 已完成 | `evidence/08-ac1-psql-session.txt` 与 `evidence/08-ac1-psql-screenshot.png`（psql 真实会话，`ERROR: permission denied for table contacts`）；脚本化补充 `evidence/08-ac1-permission-denied.log` |
| A4 | 抽取视图 `calib.v_contact_extract` 为 `security_invoker = true`，不成为越权后门 | 已完成 | `migrations/versions/0001_calibration_baseline.py`；`scripts/check_view_security.py`（`evidence/12-view-security.log`）；`evidence/08-ac1-permission-denied.log` 视图查询成功段 |
| A5 | 受控抽取函数 `calib.extract_contacts(uuid, integer)`：`SECURITY INVOKER` + 固定 `search_path` + 列白名单 + 分页上限 5000；已 `REVOKE … FROM PUBLIC` 后再单授 | 已完成 | `sql/02_reader_grants.sql`；`evidence/07-grants-and-matrix.log` 末段 `reader_can_extract=True` 与函数 `security_definer=false`；`evidence/12-view-security.log` |
| A6 | `calib_writer` 只在 `calib` schema 内有 `CREATE` 与读写，`core` 侧仍只读白名单列 | 已完成 | `sql/03_writer_grants.sql`；`evidence/07` 中 `writer_create_core=False`、`calib` 三表 `writer_insert=True` |
| A7 | 以上授权在生产库复核 | **未完成（待现场）** | 生产库连接不在本次交付环境。复跑：`python scripts/apply_grants.py --verify`，留存与 `evidence/07` 同格式日志 |

## ② 应用权限点与职责分离

| # | 审查项 | 判定 | 证据位置 |
| --- | --- | --- | --- |
| B1 | 四个权限码注册：`calibration.run.read` / `run.create` / `version.manage` / `version.approve` | 已完成 | `migrations/versions/0002_calibration_permissions.py`；`app/permissions.py` |
| B2 | 默认授予符合需求原文：数据管理员 read+create+manage、运营主管 read+approve、集团管理层 read | 已完成 | `tests/test_permissions.py`；`evidence/01-tests-full.log` |
| B3 | 系统管理员默认无任何校准权限，且迁移显式 `DELETE` 历史授权（不靠「没人给」） | 已完成 | `0002_calibration_permissions.py` upgrade 末段；`evidence/09-api-tests.log` 中 `sys_admin` 403 |
| B4 | 版本提交人与批准人必须是不同人；自批返回 `403 SELF_APPROVAL_FORBIDDEN` 并落 deny 审计 | 已完成 | `app/routes/calibration.py`；`evidence/09-api-tests.log` |
| B5 | 数据范围：`data_admin`/`ops_manager` 限本组织，`group_exec` 全局，跨租户列表互不可见 | 已完成 | `tests/test_api_pg.py::test_org_isolation_between_tenants`；`evidence/09-api-tests.log` |
| B6 | S2-IAM 真实令牌校验 | **未完成（待现场）** | 当前为接口桩；`CALIB_IAM_MODE=jwt` 时调试头一律 401/501，已由 `test_jwt_mode_refuses_debug_headers` 固定。待 S2-IAM 提供校验 SDK/公钥后替换 `deps.get_principal` |

## ③ 产物存储与生命周期

| # | 审查项 | 判定 | 证据位置 |
| --- | --- | --- | --- |
| C1 | 产物只能写入客户自有对象的指定桶与 `calibration/` 前缀；其它桶、前缀外、绝对路径、`..`、反斜杠一律拒绝 | 已完成 | `app/storage.py`；`tests/test_storage.py`；`evidence/01-tests-full.log` |
| C2 | 生命周期规则：`calibration/` 前缀、`Expiration.Days=180`、`Status=Enabled`、未完成分片 3 天清理；桶名运行时由 `CALIB_ARTIFACT_BUCKET` 注入 | 已完成 | `config/artifact-lifecycle.json`（只放结构，无桶名）；`evidence/04b-lifecycle-check.log`（注入虚构桶名后退出码 0） |
| C3 | 配置校验器拒绝 179 / 181 / 停用 / 缺字段 / 前缀不符 / 策略非法 / 分片天数不为 3；未注入桶名报 `MISSING_ENV` 并退出码 2；dry-run 只算不删 | 已完成 | `app/lifecycle.py`；`tests/test_lifecycle.py`；`evidence/01-tests-full.log`、`evidence/04-lifecycle-check-missing-env.log`、`evidence/04c-lifecycle-dry-run.log` |
| C4 | 生命周期配置真实下发到客户桶 | **未完成（待现场）** | 需要客户桶名与 `s3:PutLifecycleConfiguration` 权限。结构校验与 dry-run 已通过，下发 payload 形状由 `--print-json` 与测试固定。复跑：`CALIB_ARTIFACT_BUCKET=<客户桶名> python -m app.lifecycle --apply` |
| C5 | 下载链接有效期固定 3600 秒，且该值不可用环境变量改大 | 已完成 | `app/config.py`（常量）；`app/routes/calibration.py`；`evidence/09-api-tests.log`；`/healthz` 输出 `download_url_ttl_seconds=3600` |
| C6 | 产物写入、签发下载链接、下载、拒绝下载、版本批准均落审计（含 `ttl_seconds`、`client_ip`、`user_agent`） | 已完成 | `app/audit.py`；`tests/test_api_pg.py`；`evidence/09-api-tests.log` |
| C7 | 审计写往 S2-AUDIT 真实服务 | **未完成（待现场）** | 当前为 JSONL 接口桩；替换 `JsonlAuditSink` 即可，事件名与字段不变 |

## ④ 自动审查脚本

| # | 审查项 | 判定 | 证据位置 |
| --- | --- | --- | --- |
| D1 | 支持 CSV / Parquet / JSON / HTML 四种产物格式 | 已完成 | `scripts/scan_artifacts.py`；`tests/test_scan_artifacts.py::test_parquet_is_scanned`；`evidence/01-tests-full.log` |
| D2 | 11 位大陆手机号格式命中并报警 | 已完成 | `evidence/03-scan-injected-alert.log`（`[high] cn_mobile`）；`evidence/scan-report.md` |
| D3 | 18 位统一社会信用代码：模 31 校验位通过才报 high，不通过降级为 info 候选 | 已完成 | `uscc_checksum_ok()`；`tests/test_scan_artifacts.py`；`evidence/03` |
| D4 | 邮箱格式命中 | 已完成 | `evidence/03-scan-injected-alert.log`；`evidence/scan-report.md` |
| D5 | 与联系人姓名哈希匹配的字符串（含自由文本中的中文姓名片段） | 已完成（机制） / 未启用（本单无真实清单） | 机制见 `name_hmac()` + `tests/test_scan_artifacts.py::test_name_hash_match_without_plaintext`；未启用原因与提示见 `evidence/03` 报告「说明」段。清单由客户用 `scripts/export_name_hashes.py` 导出 |
| D6 | 有 high 命中时退出码 3，可直接挂 CI / 定时任务 | 已完成 | `evidence/03-scan-injected-alert.log`（exit=3）、`evidence/02-scan-clean.log`（exit=0）、`scripts/verify_all.py` |
| D7 | 报告本身不二次泄漏：样本脱敏、姓名只出哈希前缀 | 已完成 | `samples/injected` 扫描后 `evidence/scan-report.md` 中形如 `138****78`、`o***@e***.com`、`hmac:xxxxxxxx...` |
| D8 | 生产桶内全量历史产物扫描 | **未完成（待现场）** | 本次只扫仓库内虚构样例；生产需先把对象同步到可读目录，再 `python scripts/scan_artifacts.py <目录> --report … --json-out … --fail-on high` |

## 未完成项汇总与复跑方式

| 项 | 阻塞原因 | 复跑命令 |
| --- | --- | --- |
| A7 生产库授权复核 | 交付环境连不到客户生产库 | `python scripts/apply_grants.py --verify` |
| B6 S2-IAM 令牌接入 | 需要对方校验 SDK / 公钥，当前只有接口桩 | 替换 `app/deps.py::get_principal` 后设 `CALIB_IAM_MODE=jwt`，调试头即失效 |
| C4 生命周期真实下发 | 需要客户桶名与 `s3:PutLifecycleConfiguration` 权限 | `CALIB_ARTIFACT_BUCKET=<客户桶名> python -m app.lifecycle --apply` |
| C7 S2-AUDIT 真实对接 | 需要对方审计接口地址与鉴权 | 替换 `JsonlAuditSink` 为 HTTP sink |
| D5 姓名清单 | 需客户从自有联系人库导出（密钥只在客户环境） | `export CALIB_NAME_HASH_KEY=…; python scripts/export_name_hashes.py --names names.txt --out name_hashes.txt` |
| D8 生产桶全量扫描 | 需要导出桶内对象 | `python scripts/scan_artifacts.py <导出目录> --report … --json-out … --fail-on high` |

## 证据文件清单

| 文件 | 内容 |
| --- | --- |
| `evidence/01-tests-full.log` | 全量测试（不含数据库用例） |
| `evidence/02-scan-clean.log` | 干净样例扫描：0 命中、退出码 0 |
| `evidence/03-scan-injected-alert.log` | 注入样例扫描：10 条 high 命中、退出码 3 |
| `evidence/scan-report.md` / `.json` | 注入样例的审查报告（脱敏样本）与机器可读结果 |
| `evidence/04-lifecycle-check-missing-env.log` | 未注入桶名时的结构校验：`MISSING_ENV: CALIB_ARTIFACT_BUCKET`，退出码 2 |
| `evidence/04b-lifecycle-check.log` | 注入虚构桶名后的校验：`LIFECYCLE: OK`、180 天、TTL 3600，退出码 0 |
| `evidence/04c-lifecycle-dry-run.log` | dry-run：`objects_expired=2` 与两条 `key_prefix`，未删除任何对象 |
| `evidence/05-lifecycle-print-json.log` | 将下发给对象存储的生命周期 JSON |
| `evidence/06-migrate.log` | `alembic upgrade head` 从空库建到 head |
| `evidence/07-grants-and-matrix.log` | 授权脚本执行 + 由 PostgreSQL 计算的权限矩阵 |
| `evidence/08-ac1-permission-denied.log` | AC1 逐语句转录：敏感列 `42501`，白名单列/视图/函数成功 |
| `evidence/08-ac1-psql-session.txt` | AC1 的 psql 16.4 会话原文（版本行、`db=>` 提示符、`ERROR: permission denied for table contacts`） |
| `evidence/08-ac1-psql-screenshot.png` | AC1 的 psql 会话截图（由上面会话原文渲染，等宽字体，含提示符与 ERROR 行） |
| `evidence/08-ac1-permission-denied.png` | 脚本化补充证据的截图（psycopg 逐语句转录，非 SQL 客户端截图） |
| `evidence/12-view-security.log` | 视图/函数边界自检：静态 + 动态，退出码 0 |
| `evidence/09-api-tests.log` | 接口联调：权限拦截、自批拦截、租户隔离、产物上传与下载、审计 |
