-- 01_roles.sql
-- 目的：创建校准链路的两个组角色。二者均为 NOLOGIN：只能由 S2-IAM 的登录账号通过成员关系 + SET ROLE 显式激活，
--       避免出现可直接用口令登录的共享账号（共享口令无法归因到人，审计日志会失去意义）。
-- 幂等：重复执行不报错。目标版本：PostgreSQL 16。

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'calib_reader') THEN
        CREATE ROLE calib_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'calib_writer') THEN
        CREATE ROLE calib_writer NOLOGIN;
    END IF;
END
$$;

COMMENT ON ROLE calib_reader IS '校准链路只读抽取角色：仅列级 SELECT，无登录能力，NOINHERIT 需显式激活';
COMMENT ON ROLE calib_writer IS '校准 schema 读写角色：只管 calib.*，无登录能力，NOINHERIT 需显式激活';

-- 防止后续被误改成高权限角色
ALTER ROLE calib_reader NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE calib_writer NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- 默认权限从 PUBLIC 手里收回：新建对象不默认对所有人可读
REVOKE ALL ON SCHEMA core FROM PUBLIC;
REVOKE ALL ON SCHEMA calib FROM PUBLIC;
