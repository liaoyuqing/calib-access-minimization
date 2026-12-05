"""授权 SQL 与配置文件的静态断言：把「不该出现的东西」钉死在测试里。"""
from __future__ import annotations

import json
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = PROJECT_ROOT / "sql"

SENSITIVE_COLUMNS = ("name", "uscc", "mobile_enc", "mobile_hash", "name_hash", "summary")
ALLOWED_COLUMNS = {
    "contact_id", "org_id", "site_id", "industry_code", "region_code",
    "match_score", "created_at", "updated_at", "deleted_at",
}


def _sql(name: str) -> str:
    return (SQL_DIR / name).read_text(encoding="utf-8")


def _grant_block(sql: str, table: str) -> str:
    pattern = re.compile(r"GRANT\s+SELECT\s*\((.*?)\)\s*ON\s+" + re.escape(table), re.S | re.I)
    match = pattern.search(sql)
    assert match, "没有找到 " + table + " 的列级授权"
    # 去掉 -- 行内注释，注释里出现列名不算授权
    return re.sub(r"--[^\n]*", "", match.group(1))


def test_roles_are_nologin_and_not_privileged():
    sql = _sql("01_roles.sql")
    assert sql.count("NOLOGIN") >= 2
    for keyword in ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS", "NOINHERIT"):
        assert keyword in sql
    assert "calib_reader" in sql and "calib_writer" in sql


def test_reader_grants_exactly_the_whitelist_columns():
    block = _grant_block(_sql("02_reader_grants.sql"), "core.contacts")
    granted = {c.strip() for c in block.replace("\n", " ").split(",") if c.strip()}
    assert granted == ALLOWED_COLUMNS
    for column in SENSITIVE_COLUMNS:
        assert column not in granted


def test_reader_gets_no_table_level_or_dml_privilege():
    sql = _sql("02_reader_grants.sql")
    assert not re.search(r"GRANT\s+SELECT\s+ON\s+core\.contacts", sql, re.I)
    assert not re.search(r"GRANT\s+(INSERT|UPDATE|DELETE|TRUNCATE)", sql, re.I)
    assert not re.search(r"GRANT\s+ALL", sql, re.I)
    assert not re.search(r"TO\s+PUBLIC", sql, re.I)


def test_no_security_definer_anywhere():
    sql = _sql("02_reader_grants.sql")
    migration = (PROJECT_ROOT / "migrations" / "versions" / "0001_calibration_baseline.py").read_text(encoding="utf-8")
    assert "SECURITY DEFINER" not in migration
    assert "SECURITY INVOKER" in migration
    for path in sorted(SQL_DIR.glob("*.sql")):
        text = path.read_text(encoding="utf-8")
        assert "SECURITY DEFINER" not in text, path.name + " 不得使用 SECURITY DEFINER"
    assert "security_invoker = true" in migration.lower()
    assert "REVOKE ALL ON FUNCTION calib.extract_contacts(uuid, integer) FROM PUBLIC" in sql
    assert "GRANT EXECUTE ON FUNCTION calib.extract_contacts(uuid, integer) TO calib_reader" in sql


def test_writer_grants_are_scoped_to_calib_schema():
    sql = _sql("03_writer_grants.sql")
    # calib 内可建对象并可读写；core 侧只有 USAGE 与白名单列 SELECT
    assert re.search(r"GRANT\s+USAGE,\s*CREATE\s+ON\s+SCHEMA\s+calib\s+TO\s+calib_writer", sql, re.I)
    assert re.search(r"GRANT\s+USAGE\s+ON\s+SCHEMA\s+core\s+TO\s+calib_writer", sql, re.I)
    assert "CREATE ON SCHEMA core" not in sql
    assert not re.search(r"GRANT\s+(INSERT|UPDATE|DELETE)[^;]*ON\s+core\.contacts", sql, re.I)
    assert not re.search(r"GRANT\s+ALL", sql, re.I)
    assert not re.search(r"TO\s+PUBLIC", sql, re.I)


def test_verify_script_covers_sensitive_columns():
    sql = _sql("04_verify_privileges.sql")
    for column in SENSITIVE_COLUMNS:
        assert "'" + column + "'" in sql


def test_lifecycle_config_is_180_days():
    config = json.loads((PROJECT_ROOT / "config" / "artifact-lifecycle.json").read_text(encoding="utf-8"))
    assert config["retention_days"] == 180
    assert config["presign_ttl_seconds"] == 3600
    assert config["status"] == "Enabled"
    assert config["prefix"] == "calibration/"
    assert config["bucket_env"] == "CALIB_ARTIFACT_BUCKET"
    assert "bucket" not in {k.lower() for k in config}, "桶名必须由环境变量注入，不得写进配置"
