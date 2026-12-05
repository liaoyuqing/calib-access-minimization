-- 99_drop.sql
-- 仅用于测试库清理：删掉本单创建的对象与两个组角色。生产环境不要执行。
-- 顺序：先删 schema（连同其上的授权），再删角色；否则 DROP ROLE 会因其上仍有授权而失败。

DROP SCHEMA IF EXISTS calib CASCADE;
DROP SCHEMA IF EXISTS core CASCADE;
DROP SCHEMA IF EXISTS iam CASCADE;
DROP TABLE IF EXISTS public.alembic_version;

DROP ROLE IF EXISTS calib_reader;
DROP ROLE IF EXISTS calib_writer;
