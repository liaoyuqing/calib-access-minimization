# 校准链路 · 数据访问权限与数据最小化（订单 2246）

会员空间平台的「校准」链路（数据管理员发起校准、运营主管批准版本、产物落对象存储、下载留审计）
在权限与数据最小化上的一道收口。仓库交付四件事：

| 可交付项 | 落地文件 | 说明 |
| --- | --- | --- |
| 授权 SQL | `sql/01_roles.sql`、`sql/02_reader_grants.sql`、`sql/03_writer_grants.sql`、`sql/04_verify_privileges.sql` | 只读角色 `calib_reader` 只拿列级白名单；`calib_writer` 只能写 `calib` schema |
| 权限点注册迁移 | `migrations/versions/0002_calibration_permissions.py` | 四个权限码 + 默认角色授予，系统管理员显式「无」 |
| 产物生命周期配置 | `config/artifact-lifecycle.json` + `app/lifecycle.py` | 配置只放结构（`calibration/` 前缀、180 天到期删除、分片清理），桶名运行时由环境变量注入；结构校验 / dry-run / 下发三件套 |
| 扫描脚本与审查清单 | `scripts/scan_artifacts.py`、`docs/calibration-review-checklist.md` | 扫 CSV/Parquet/JSON/HTML 中的手机号、信用代码、邮箱、联系人姓名哈希；命中报警，报告本身不二次泄漏 |

另外附一条可运行的服务链路（`app/`）作为证据载体：权限点真的拦得住、版本真的不能自批、
产物真的只落指定桶、下载链接真的 1 小时过期且留审计。

## 目录结构

```
app/                     校准链路的接口与领域逻辑（FastAPI + SQLAlchemy）
  config.py              环境变量收口；180 天与 3600 秒是常量，不可用 env 改大
  permissions.py         四个权限点与默认角色矩阵（系统管理员为空集，导入期自检）
  iam.py                 S2-IAM 接口桩：角色解析、数据范围；jwt 模式一律拒绝调试头
  audit.py               S2-AUDIT 接口桩：JSONL / 内存两种 sink
  storage.py             对象存储：桶与前缀白名单、HMAC 预签名、S3 预签名
  lifecycle.py           生命周期结构校验、dry-run 与下发（CLI：--check / --print-json / --apply）
  namehash.py            姓名哈希密钥装载：只认环境变量、>= 32 字节、缺失拒绝启动
  routes/calibration.py  任务、版本、产物的全部接口
migrations/              Alembic（0001 基线、0002 权限点）
sql/                     授权 SQL（01 角色 / 02 只读 / 03 读写 / 04 权限矩阵 / 99 清理）
                         + ac1_psql_session.sql（AC1 人工复核用语句）
config/                  artifact-lifecycle.json（结构）、sample-objects-manifest.json（dry-run 样例）
scripts/                 scan_artifacts.py（扫描）、apply_grants.py、ac1_permission_evidence.py、
                         check_view_security.py（视图/函数边界自检）、demo_login_roles.py（AC1 复核用）、
                         export_name_hashes.py、render_evidence_png.py、verify_all.py
samples/                 clean/（应放行）与 injected/（应报警）的虚构样例
tests/                   单元与接口用例，数据库用例由 CALIB_TEST_DSN 控制
evidence/                真实运行日志、psql 会话原文与截图（由脚本产出，不是手写）
docs/                    审查清单（AC3 交付物）
```

## 快速开始

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate   Windows: .venv\Scripts\activate
pip install -r requirements.txt

export CALIB_DATABASE_URL='postgresql+psycopg://<user>:<password>@<db-host>:<port>/<db>'

python -m alembic upgrade head          # 建 core / calib / iam 三个 schema、表、视图、函数
python scripts/apply_grants.py --verify # 打授权并打印权限矩阵
python -m pytest tests -q               # 单元用例（数据库用例默认跳过）
CALIB_TEST_DSN="$CALIB_DATABASE_URL" python -m pytest tests -q   # 含接口联调与视图动态检查
python scripts/verify_all.py            # 不需要数据库的那部分验收项一键复跑
```

不需要数据库也能看的部分（全部离线可复现）：

```bash
python scripts/scan_artifacts.py samples/injected            # 期望退出码 3（报警）
python scripts/scan_artifacts.py samples/clean               # 期望退出码 0
python scripts/check_view_security.py --sql-only             # 期望 VIEW-SECURITY: OK
python -m app.lifecycle --check                              # 未注入桶名：MISSING_ENV: CALIB_ARTIFACT_BUCKET，退出码 2
CALIB_ARTIFACT_BUCKET=calib-artifacts-demo python -m app.lifecycle --check   # 期望 LIFECYCLE: OK
python -m app.lifecycle --apply --dry-run --objects-manifest config/sample-objects-manifest.json
                                                            # 只算到期对象，不删不改，退出码 0
```

起服务（可选，用于手工验证接口）：

```bash
export CALIB_STORAGE_BACKEND=local
export CALIB_IAM_MODE=stub
uvicorn app.main:app --port 8080
```

身份在 `stub` 模式下由三个请求头提供（**只允许本地与测试环境**）：
`X-Debug-User`、`X-Debug-Org`（UUID）、`X-Debug-Roles`（逗号分隔）。
`CALIB_IAM_MODE=jwt` 时这些头一律不被接受，接口返回 `501 IAM_NOT_WIRED`，等 S2-IAM 令牌校验接进来。

## 验收逐条复现

三条验收判据都能在没有数据库、或只有一台测试库的环境里跑出来；每条的命令、期望与实测
都记录在 `evidence/` 里的原始日志中（未做任何修饰）。

### AC1 · `calib_reader` 查询联系人表 `mobile_enc` 列时报权限错误

AC1 要求的是 SQL 客户端里的真实会话输出，所以这一条用 psql 16.4 以 `calib_reader` 身份连库执行，
会话原文（含版本行、`db=>` 提示符、ERROR 行）与渲染出的截图都在 `evidence/` 里：

```bash
python -m alembic upgrade head
python scripts/apply_grants.py --verify

# 测试库里给两个角色临时开 LOGIN（口令只从环境变量读，不回显、不入仓）
export CALIB_DEMO_PASSWORD='<演示口令，>=12 字符>'
python scripts/demo_login_roles.py

# 以只读角色连库；会话内逐条执行 sql/ac1_psql_session.sql 里的语句
export PGPASSWORD="$CALIB_DEMO_PASSWORD"
psql -h <db-host> -p <port> -U calib_reader -d <db>
```

会话内至少包含：

```sql
\conninfo
SELECT current_user, current_setting('default_transaction_read_only');
SELECT contact_id, mobile_enc FROM contacts LIMIT 5;
SELECT has_table_privilege('calib_reader','core.contacts','SELECT') AS tbl_select,
       has_column_privilege('calib_reader','core.contacts','mobile_enc','SELECT') AS col_mobile_enc;
SELECT contact_id, name FROM contacts LIMIT 5;
```

期望：`\conninfo` 显示 `user=calib_reader`；两条带敏感列的 SELECT 都以
`ERROR:  permission denied for table contacts`（SQLSTATE 42501）结束；权限函数的返回是
`tbl_select=f`、`col_mobile_enc=f`（列级授权而不是表级）；同一角色读白名单列仍成功。
再以 `calib_writer` 连一次，`SELECT contact_id, industry_code FROM contacts` 可读、
`mobile_enc` 仍被拒，证明「写角色」也不是全列可见。

实测：`evidence/08-ac1-psql-session.txt`（psql 会话原文）、`evidence/08-ac1-psql-screenshot.png`（同一会话截图）、
`evidence/07-grants-and-matrix.log`（权限矩阵）。脚本化版本 `scripts/ac1_permission_evidence.py` 的输出
（逐语句 + SQLSTATE）保留在 `evidence/08-ac1-permission-denied.log`，作为可自动复跑的补充证据。

### AC2 · 扫描脚本对注入手机号格式字符串的样例文件报警

```bash
python scripts/scan_artifacts.py samples/injected --report evidence/scan-report.md \
    --json-out evidence/scan-report.json
echo $?    # 期望 3
python scripts/scan_artifacts.py samples/clean
echo $?    # 期望 0
```

期望：注入样例报 `[high] cn_mobile / email / uscc` 命中、退出码 3；干净样例 0 命中、退出码 0；
报告内样本身一律脱敏（手机号 `138****78`、邮箱 `o***@e***.com`），报告本身不会变成新的泄漏源。
实测见 `evidence/03-scan-injected-alert.log`、`evidence/02-scan-clean.log`、`evidence/scan-report.md`。

产物生命周期是 AC2 的一部分，不接客户桶也能完整复现，靠三件套：

```bash
# 1) 结构校验：未注入桶名必须拒绝，且报出缺哪个变量
python -m app.lifecycle --check
echo $?    # 期望 2，输出 MISSING_ENV: CALIB_ARTIFACT_BUCKET

# 2) 环境变量注入桶名（虚构桶名即可，不需要任何云权限）
CALIB_ARTIFACT_BUCKET=calib-artifacts-demo python -m app.lifecycle --check
echo $?    # 期望 0，输出 LIFECYCLE: OK / retention_days=180 / presign_ttl_seconds=3600

# 3) dry-run：只算到期对象数与将删除的 key 前缀，不删任何东西
CALIB_ARTIFACT_BUCKET=calib-artifacts-demo python -m app.lifecycle --apply --dry-run \
    --objects-manifest config/sample-objects-manifest.json
echo $?    # 期望 0，输出 objects_expired=2 与两条 key_prefix
```

实测见 `evidence/04-lifecycle-check-missing-env.log`（退出码 2）、`evidence/04b-lifecycle-check.log`（退出码 0）、
`evidence/04c-lifecycle-dry-run.log`（退出码 0）。真正下发（`--apply` 不带 `--dry-run`）需要客户桶权限，本次未执行。

### AC3 · 审查清单逐项标明完成情况并附证据位置

见 `docs/calibration-review-checklist.md`：四个审查域逐项列出判定、证据文件与未完成项的原因。

## 关键实现说明

**列级授权而不是视图/表级。** `calib_reader` 是 `NOLOGIN`、`NOINHERIT`、`NOBYPASSRLS` 的
功能角色，只有 `core.contacts` 的 9 个列（含 `deleted_at` 这类运维字段，不含任何联系方式或
姓名相关列）。授权脚本先 `REVOKE` 再 `GRANT`，可重复执行且不会因为历史授权残留而放宽。

**视图必须 `security_invoker = true`。** 默认的 `security_definer` 视图会以视图属主身份读基表，
等于给只读角色开了一道绕过列级授权的后门；本仓库的视图显式 `security_invoker`，调用者没有
的列，视图也拿不到。`scripts/check_view_security.py` 做静态检查（SQL 文本与迁移文本）与动态检查
（`pg_class.reloptions`、`pg_proc.prosecdef`），任何不带 `security_invoker=true` 的视图或任何
`SECURITY DEFINER` 函数都会以退出码 1 被拦下，并列出对象名。

**函数按调用者身份执行。** 需要多列出口时走 `calib.extract_contacts(uuid, integer)`：
`SECURITY INVOKER` + 固定 `search_path` + 返回列白名单 + 分页上限 1..5000。刻意不用
`SECURITY DEFINER`：函数只返回调用者本就有列级 SELECT 的字段，DEFINER 会让「谁能执行谁就能读到
属主的全部权限」，是列级最小化的反向操作。PostgreSQL 默认把函数 `EXECUTE` 授给 `PUBLIC`，
所以授权脚本先 `REVOKE ... FROM PUBLIC` 再单独授给 `calib_reader`。

**180 天与 1 小时写死为常量。** `app/config.py` 里的 `ARTIFACT_RETENTION_DAYS = 180` 与
`DOWNLOAD_URL_TTL_SECONDS = 3600` 刻意不读环境变量：一旦可配置，现场用一行 env 就能把它们改大，
数据最小化就只剩下一句口号。生命周期配置只放结构，桶名运行时由 `CALIB_ARTIFACT_BUCKET` 注入；
179、181、停用规则、缺 `AbortIncompleteMultipartUpload`、前缀不符、策略枚举非法都会报错
（`tests/test_lifecycle.py` 逐条钉住）。

**产物只能进指定桶的指定前缀。** `validate_artifact_location()` 拒绝其它桶、前缀外路径、绝对路径、
反斜杠、`..`、空段、非法字符与超长键；上传时对象键由服务端生成（`calibration/<org>/<run>/<uuid>/<file>`），
不信任客户端给的名字。

**职责分离在服务端强制。** 批准接口比对 `created_by` 与当前用户，同一个人就是
`403 SELF_APPROVAL_FORBIDDEN`，并且无论批准成功还是被拒都落审计。系统管理员的默认权限集合是
空集，导入期自检会直接断言这一点，避免「管理员」被当成通配符。

**姓名匹配用 HMAC 而不是明文或裸 SHA256。** 中文常见姓名只有几千个，裸 SHA256 可穷举；清单里只存
`HMAC-SHA256(NFKC + 去空白 + casefold)`。密钥只从环境变量 `CALIB_NAME_HASH_KEY` 读一次，
长度必须 >= 32 字节，缺失或过短直接拒绝启动（退出码 2），**没有任何默认值可回落**；
命令行不接受 `--hash-key`，日志与报告只打印 `key_fingerprint=sha256(key)[:8]`，
绝不打印密钥或任何明文姓名。

**扫描器宁多勿漏、但不制造新泄漏。** 候选生成用「整值 + 分隔 token + 2~4 个连续汉字」，
再用哈希确认；报告里的样本一律脱敏；信用代码先做 GB 32100-2015 模 31 校验，校验位不通过的
降级为 `info` 候选交人工确认，避免把普通 18 位串都当泄漏刷屏。

## 安全自查

| 检查项 | 手段 | 期望 |
| --- | --- | --- |
| 视图执行身份 | `scripts/check_view_security.py`（静态 `sql/` + `migrations/`，动态 `pg_class.reloptions`） | 所有视图 `security_invoker=true`，退出码 0 |
| 函数执行身份 | 同上（静态文本 + `pg_proc.prosecdef`） | 无 `SECURITY DEFINER`，退出码 0 |
| 列级最小化 | `sql/04_verify_privileges.sql` 权限矩阵 | 6 个敏感列 `false`，9 个白名单列 `true` |
| 哈希密钥 | `app/namehash.py` | 只读 env、>= 32 字节、缺失退出码 2、无默认值 |
| 产物位置 | `validate_artifact_location()` + 生命周期结构校验 | 非白名单桶/前缀外键被拒 |
| 证据卫生 | 提交前扫描 | 仓库内无口令、无本机路径、无内网地址 |

## 测试

- `tests/` 覆盖：权限矩阵、迁移与代码一致性、IAM 桩边界、桶/前缀白名单、1 小时签名、
  生命周期结构与 CLI 两态、dry-run 计数、扫描器四类命中与脱敏、HMAC 密钥装载、
  授权 SQL 静态断言、视图/函数边界（静态 + 真实库动态）、以及真实 PostgreSQL 接口联调。
- 数据库用例用 `CALIB_TEST_DSN` 控制，不设置就跳过，保证「克隆下来不装数据库也能跑通单测」。
- 实测：`evidence/01-tests-full.log`（不含数据库用例）与 `evidence/09-api-tests.log`（含数据库）。

## 与既有系统的对接点

| 对接面 | 当前实现 | 生产替换方式 |
| --- | --- | --- |
| S2-IAM | `app/iam.py` 接口桩 + 调试头 | `CALIB_IAM_MODE=jwt`，在 `deps.get_principal` 里换成令牌校验并注入 `Principal` |
| S2-AUDIT | `JsonlAuditSink` 追加 JSONL | 换成向 S2-AUDIT `POST /audit/events` 的客户端，事件名与字段不变 |
| 对象存储 | `local` 本地签名 / `s3` 预签名 | `CALIB_STORAGE_BACKEND=s3` + 实例角色；桶名由 `CALIB_ARTIFACT_BUCKET` 注入 |
| CRM 主数据 | `core.contacts` 表结构随迁移创建 | 对接真实 `core.contacts` 时只需保证列名一致，授权脚本不变 |

## 已知限制

- 真正下发 `--apply` 需要客户桶权限与 boto3 凭据，本次只做到结构校验与 dry-run；下发 payload 的形状由
  `tests/test_lifecycle.py` 与 `--print-json` 固定。
- `CALIB_IAM_MODE=jwt` 只做到「拒绝调试头 + 返回 501」，令牌校验要等 S2-IAM 的 SDK/公钥。
- 联系人姓名哈希清单需要客户用 `scripts/export_name_hashes.py` 从自己的库导出；没有清单时扫描器会
  在报告里明确写出「姓名匹配未启用」，不当作通过。
- 扫描器按格式特征匹配，不做分词与上下文判断；`info` 级候选需要人工确认。
- 迁移与授权脚本假设 `core.contacts` 由本仓库迁移创建；接入既有 CRM 库时先用
  `sql/04_verify_privileges.sql` 核对列名。
- AC1 截图用的是测试库与临时登录角色；生产环境两个角色保持 `NOLOGIN`，应用以连接池账号 `SET ROLE` 切入。

## 仓库卫生

- 仓库不含任何口令、连接串、账号、内网地址；`.env.example` 只有变量名与占位符。
- 证据日志里的连接串统一显示为 `postgresql://<role>:***@<db-host>/<db>`。
- `tests/` 与 `samples/` 里的数据全部虚构。
