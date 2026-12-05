-- 03_writer_grants.sql
-- calib_writer：calib schema 内读写；对 core（CRM 主数据）只读且只到白名单列，
-- 避免「写校准」顺手改掉 CRM 主数据或读走敏感列。

BEGIN;

REVOKE ALL ON SCHEMA calib FROM calib_writer;
REVOKE ALL ON ALL TABLES IN SCHEMA calib FROM calib_writer;
REVOKE ALL ON SCHEMA core FROM calib_writer;

GRANT USAGE, CREATE ON SCHEMA calib TO calib_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA calib TO calib_writer;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA calib TO calib_writer;

-- 迁移账号以后在 calib 里新建的表，也自动沿用同一套写权限
ALTER DEFAULT PRIVILEGES IN SCHEMA calib GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO calib_writer;
ALTER DEFAULT PRIVILEGES IN SCHEMA calib GRANT USAGE, SELECT ON SEQUENCES TO calib_writer;

-- core 侧：只读白名单列，不给 INSERT / UPDATE / DELETE
GRANT USAGE ON SCHEMA core TO calib_writer;
GRANT SELECT (
    contact_id,
    org_id,
    site_id,
    industry_code,
    region_code,
    match_score,
    updated_at,
    deleted_at
) ON core.contacts TO calib_writer;

COMMIT;
