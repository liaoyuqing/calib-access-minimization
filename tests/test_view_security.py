"""视图 / 函数权限边界：任何不以调用者身份执行的视图或函数都必须被拦下。"""
from __future__ import annotations

import os

import pytest

from scripts.check_view_security import check_text, dynamic_check, main, static_check


def test_repo_sql_and_migrations_are_clean():
    problems, views, functions = static_check()
    assert problems == []
    assert views >= 1, "至少应检查到 calib.v_contact_extract"
    assert functions >= 1, "至少应检查到 calib.extract_contacts"


def test_cli_static_only_exit_zero(capsys):
    assert main(["--sql-only"]) == 0
    assert "VIEW-SECURITY: OK (静态)" in capsys.readouterr().out


def test_security_definer_function_is_flagged():
    text = (
        "CREATE OR REPLACE FUNCTION calib.f(p integer) RETURNS integer "
        "LANGUAGE sql SECURITY DEFINER AS $fn$ SELECT 1 $fn$;"
    )
    problems, _, functions = check_text(text, "x.sql")
    assert functions == 1
    assert any("SECURITY DEFINER" in p for p in problems)


def test_function_must_declare_security_invoker_explicitly():
    text = "CREATE FUNCTION calib.f() RETURNS integer LANGUAGE sql AS $fn$ SELECT 1 $fn$;"
    problems, _, _ = check_text(text, "x.sql")
    assert any("未显式声明 SECURITY INVOKER" in p for p in problems)


def test_plain_view_is_flagged():
    problems, views, _ = check_text("CREATE VIEW calib.v AS SELECT 1 AS a;", "x.sql")
    assert views == 1
    assert any("security_invoker" in p for p in problems)


def test_invoker_view_passes():
    text = "CREATE OR REPLACE VIEW calib.v WITH (security_invoker = true) AS SELECT 1 AS a;"
    problems, views, _ = check_text(text, "x.sql")
    assert problems == []
    assert views == 1


def test_dynamic_check_on_live_database():
    dsn = os.environ.get("CALIB_TEST_DSN")
    if not dsn:
        pytest.skip("未设置 CALIB_TEST_DSN，跳过数据库动态检查")
    pytest.importorskip("sqlalchemy")
    problems, views, functions = dynamic_check(dsn)
    assert problems == []
    assert views >= 1 and functions >= 1
