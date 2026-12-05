-- 04_verify_privileges.sql
-- 只读核对：把「设计意图」变成可由数据库自己回答的布尔值，便于写进验收证据。

\echo '== 联系人表列级权限矩阵（true / false 由 PostgreSQL 计算）=='
SELECT col AS column_name,
       has_column_privilege('calib_reader', 'core.contacts', col, 'SELECT') AS reader_select,
       has_column_privilege('calib_writer', 'core.contacts', col, 'SELECT') AS writer_select
FROM unnest(ARRAY[
    'contact_id', 'org_id', 'site_id', 'industry_code', 'region_code', 'match_score', 'created_at', 'updated_at', 'deleted_at',
    'name', 'uscc', 'mobile_enc', 'mobile_hash', 'name_hash', 'summary'
]) AS col;

\echo '== schema 级权限 =='
SELECT has_schema_privilege('calib_reader', 'calib', 'USAGE')  AS reader_usage_calib,
       has_schema_privilege('calib_reader', 'calib', 'CREATE') AS reader_create_calib,
       has_schema_privilege('calib_writer', 'calib', 'CREATE') AS writer_create_calib,
       has_schema_privilege('calib_writer', 'core', 'CREATE')  AS writer_create_core;

\echo '== calib 表读写权限 =='
SELECT c.relname AS table_name,
       has_table_privilege('calib_writer', c.oid, 'INSERT') AS writer_insert,
       has_table_privilege('calib_reader', c.oid, 'INSERT') AS reader_insert
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'calib' AND c.relkind = 'r'
ORDER BY c.relname;

\echo '== 受控抽取函数 =='
SELECT has_function_privilege('calib_reader', 'calib.extract_contacts(uuid,integer)', 'EXECUTE') AS reader_can_extract;
