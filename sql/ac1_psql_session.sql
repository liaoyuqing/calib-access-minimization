-- ac1_psql_session.sql
-- AC1 的人工复核脚本：用 psql 以 calib_reader 身份连库后执行（也可 psql -f 直接跑）。
-- 期望：\conninfo 显示 user=calib_reader；两条 SELECT 都以
--   ERROR:  permission denied for table contacts
-- 结束；只有列白名单（不含 mobile_enc / name / uscc ...）可读。

\conninfo
SELECT current_user, current_setting('default_transaction_read_only') AS read_only;

-- 表级 SELECT 未被授予：整表读取必须是 42501
SELECT contact_id, mobile_enc FROM contacts LIMIT 5;

-- 列级授权的证据：表级 = false，白名单列 = true，敏感列 = false
SELECT has_table_privilege('calib_reader', 'core.contacts', 'SELECT') AS tbl_select,
       has_column_privilege('calib_reader', 'core.contacts', 'contact_id', 'SELECT') AS col_contact_id,
       has_column_privilege('calib_reader', 'core.contacts', 'mobile_enc', 'SELECT') AS col_mobile_enc,
       has_column_privilege('calib_reader', 'core.contacts', 'name', 'SELECT') AS col_name;

-- 再试一次敏感列，仍然必须是 permission denied
SELECT contact_id, name FROM contacts LIMIT 5;

-- 白名单列可以正常读（同一会话、同一角色）
SELECT contact_id, industry_code, region_code FROM contacts LIMIT 5;
