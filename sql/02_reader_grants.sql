-- 02_reader_grants.sql
-- calib_reader：只读、只到列级、只覆盖校准计算与抽取所需字段。
-- 显式不授予：name、uscc、mobile_enc、mobile_hash、name_hash、summary 及任何其他联系方式列。
-- 前置：alembic upgrade head 已建好 core / calib / iam 三个 schema 与抽取视图。

BEGIN;

-- 先收回历史授权，保证脚本可重复执行、且不会因为旧授权残留而失败
REVOKE ALL ON SCHEMA core FROM calib_reader;
REVOKE ALL ON SCHEMA calib FROM calib_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA core FROM calib_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA calib FROM calib_reader;

-- schema 级：只给 USAGE（能看见对象），不给 CREATE（不能在 calib 里建对象）
GRANT USAGE ON SCHEMA core TO calib_reader;
GRANT USAGE ON SCHEMA calib TO calib_reader;

-- 联系人主表：列级 SELECT，白名单只有校准计算真正用到的字段
GRANT SELECT (
    contact_id,
    org_id,
    site_id,
    industry_code,
    region_code,
    match_score,
    created_at,
    updated_at,
    deleted_at  -- 仅用于软删除过滤，不含个人信息
) ON core.contacts TO calib_reader;

-- 抽取视图（security_invoker = true：按调用者身份做权限校验，视图不会变成越权的后门）
GRANT SELECT (
    contact_id,
    org_id,
    site_id,
    industry_code,
    region_code,
    match_score,
    updated_at
) ON calib.v_contact_extract TO calib_reader;

-- 受控抽取函数：SECURITY INVOKER，返回列固定为白名单，分页上限由函数内校验。
-- 刻意不用属主身份执行（DEFINER）：调用者没有的列权限，函数也不该代为读取。
-- 注意：PostgreSQL 默认把函数 EXECUTE 授给 PUBLIC，必须先收回再只授给 calib_reader。
REVOKE ALL ON FUNCTION calib.extract_contacts(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calib.extract_contacts(uuid, integer) TO calib_reader;

COMMIT;
