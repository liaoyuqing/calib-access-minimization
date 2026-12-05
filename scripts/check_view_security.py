#!/usr/bin/env python3
"""视图与函数的权限边界自检：默认 SECURITY DEFINER / 默认视图以属主身份读表都是越权后门。

两段检查：
  1) 静态：sql/ 与 migrations/versions/ 里每个 CREATE VIEW 必须显式 WITH (security_invoker = true)；
     不允许出现 SECURITY DEFINER，函数必须显式 SECURITY INVOKER。
  2) 动态（给了 DSN 才跑）：查 pg_class.reloptions 与 pg_proc.prosecdef，把真实库里的越界对象列出来。

退出码：0 通过、1 发现越界对象、2 用法/连接问题。
用法：
    python scripts/check_view_security.py                      # 只做静态检查
    CALIB_TEST_DSN=postgresql+psycopg://... python scripts/check_view_security.py   # 静态 + 动态
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

SQL_DIR = PROJECT_ROOT / "sql"
MIGRATIONS_DIR = PROJECT_ROOT / "migrations" / "versions"

VIEW_RE = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([A-Za-z0-9_.\"]+)", re.I)
FUNC_RE = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([A-Za-z0-9_.\"]+)", re.I)


def _scan_files() -> list[Path]:
    files: list[Path] = []
    for directory, patterns in ((SQL_DIR, ("*.sql",)), (MIGRATIONS_DIR, ("*.py",))):
        if not directory.is_dir():
            continue
        for pattern in patterns:
            files.extend(sorted(directory.glob(pattern)))
    return files


def static_check(files: list[Path] | None = None) -> tuple[list[str], int, int]:
    files = files if files is not None else _scan_files()
    problems: list[str] = []
    views = 0
    functions = 0
    for path in files:
        text = path.read_text(encoding="utf-8")
        try:
            rel = path.relative_to(PROJECT_ROOT).as_posix()
        except ValueError:
            rel = path.name
        found, file_views, file_functions = check_text(text, rel)
        problems.extend(found)
        views += file_views
        functions += file_functions
    return problems, views, functions


def check_text(text: str, label: str) -> tuple[list[str], int, int]:
    """对一段 SQL / 迁移文本做静态检查，返回 (问题, 视图数, 函数数)。"""
    problems: list[str] = []
    views = 0
    functions = 0
    for match in VIEW_RE.finditer(text):
        views += 1
        window = text[match.start(): match.start() + 800]
        if not re.search(r"security_invoker\s*=\s*true", window, re.I):
            problems.append(f"{label}: 视图 {match.group(1)} 未声明 security_invoker = true")
    for match in FUNC_RE.finditer(text):
        functions += 1
        window = text[match.start(): match.start() + 700]
        if re.search(r"SECURITY\s+DEFINER", window, re.I):
            problems.append(f"{label}: 函数 {match.group(1)} 使用了 SECURITY DEFINER（会绕过调用者的列级授权）")
        elif not re.search(r"SECURITY\s+INVOKER", window, re.I):
            problems.append(f"{label}: 函数 {match.group(1)} 未显式声明 SECURITY INVOKER")
    if re.search(r"SECURITY\s+DEFINER", text, re.I) and not FUNC_RE.search(text):
        problems.append(f"{label}: 文本中出现 SECURITY DEFINER")
    return problems, views, functions


def dynamic_check(dsn: str) -> tuple[list[str], int, int]:
    from sqlalchemy import create_engine, text

    problems: list[str] = []
    engine = create_engine(dsn)
    with engine.connect() as conn:
        view_rows = conn.execute(
            text(
                """
                SELECT n.nspname || '.' || c.relname AS obj,
                       COALESCE(array_to_string(c.reloptions, ','), '') AS opts
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind = 'v'
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY 1
                """
            )
        ).all()
        for obj, opts in view_rows:
            compact = (opts or "").replace(" ", "")
            if "security_invoker=true" not in compact:
                problems.append(f"数据库对象 {obj}: 视图缺少 security_invoker=true（relsoptions={opts!r}）")
        func_rows = conn.execute(
            text(
                """
                SELECT n.nspname || '.' || p.proname AS obj
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE p.prosecdef
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY 1
                """
            )
        ).all()
        for (obj,) in func_rows:
            problems.append(f"数据库对象 {obj}: 函数是 SECURITY DEFINER")
        func_total = conn.execute(
            text(
                """
                SELECT count(*)
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
                """
            )
        ).scalar_one()
    return problems, len(view_rows), int(func_total)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="视图 / 函数权限边界自检")
    parser.add_argument("--dsn", default=None, help="可选：给了就做数据库动态检查")
    parser.add_argument("--sql-only", action="store_true", help="强制只做静态检查")
    args = parser.parse_args(argv)

    problems, views, functions = static_check()
    mode = "静态"

    dsn = args.dsn or os.environ.get("CALIB_TEST_DSN") or os.environ.get("CALIB_DATABASE_URL")
    if dsn and not args.sql_only:
        try:
            dyn_problems, dyn_views, dyn_funcs = dynamic_check(dsn)
        except Exception as exc:  # pragma: no cover - 需要真实库
            print("VIEW-SECURITY: ERROR - 动态检查连库失败：" + type(exc).__name__)
            return 2
        problems.extend(dyn_problems)
        views += dyn_views
        functions += dyn_funcs
        mode = "静态 + 动态"

    if problems:
        print("VIEW-SECURITY: FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1

    print(f"VIEW-SECURITY: OK ({mode}) views={views} functions={functions}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
