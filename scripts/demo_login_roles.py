#!/usr/bin/env python3
"""为 AC1 的人工复核准备两个可登录角色（仅测试库使用）。

生产环境这两个角色保持 NOLOGIN：应用用连接池账号 SET ROLE 切入。做 AC1 的 psql
截图时需要真正以 calib_reader / calib_writer 连接，所以这里临时开 LOGIN 并设口令。

口令只从环境变量 CALIB_DEMO_PASSWORD 读取（>= 12 字符），不落盘、不进命令行、不进仓库。

用法：
    CALIB_DATABASE_URL=... CALIB_DEMO_PASSWORD=... python scripts/demo_login_roles.py
"""
from __future__ import annotations

import os
import sys

from sqlalchemy import create_engine, text

MIN_PASSWORD_LENGTH = 12


def _literal(value: str) -> str:
    """ALTER ROLE ... PASSWORD 只接受字符串字面量，这里做单引号转义。"""
    return "'" + value.replace("'", "''") + "'"


def main() -> int:
    dsn = os.environ.get("CALIB_DATABASE_URL")
    password = os.environ.get("CALIB_DEMO_PASSWORD", "")
    if not dsn:
        print("DEMO-LOGIN: FAIL - 缺少 CALIB_DATABASE_URL")
        return 2
    if len(password) < MIN_PASSWORD_LENGTH:
        print("DEMO-LOGIN: FAIL - CALIB_DEMO_PASSWORD 至少 " + str(MIN_PASSWORD_LENGTH) + " 个字符")
        return 2

    engine = create_engine(dsn)
    with engine.begin() as conn:
        for role in ("calib_reader", "calib_writer"):
            conn.execute(text(f"ALTER ROLE {role} LOGIN"))
            conn.execute(text(f"ALTER ROLE {role} PASSWORD {_literal(password)}"))
            conn.execute(text(f"ALTER ROLE {role} SET search_path = core, pg_catalog"))
    print("DEMO-LOGIN: OK - calib_reader / calib_writer 已可登录（口令来自环境变量，未回显）")
    print("DEMO-LOGIN: 复核时连接串写成 postgresql://<role>:***@<db-host>/<db>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
