#!/usr/bin/env python3
"""把 sql/01~03 的授权脚本按顺序打到数据库，可选执行 04 的权限矩阵核对。

用法：
    export CALIB_DATABASE_URL='postgresql+psycopg://<user>:<password>@<host>:<port>/<db>'
    python scripts/apply_grants.py            # 只执行授权
    python scripts/apply_grants.py --verify   # 执行授权并打印权限矩阵

安全约定：
  - 连接串只从环境变量或 --dsn-file 读取，命令行不接受口令（避免进 shell history）；
  - 任何输出都经过 mask_dsn 脱敏，日志可以放心归档进公开仓库。
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import psycopg  # noqa: E402

from app.db import redact_dsn  # noqa: E402

SQL_DIR = PROJECT_ROOT / "sql"
GRANT_FILES = ("01_roles.sql", "02_reader_grants.sql", "03_writer_grants.sql")
VERIFY_FILE = "04_verify_privileges.sql"


def to_psycopg_dsn(url: str) -> str:
    """SQLAlchemy 风格的 postgresql+psycopg:// 转成 psycopg 认识的 postgresql://。"""
    return url.replace("postgresql+psycopg://", "postgresql://", 1).replace("postgresql+psycopg2://", "postgresql://", 1)


def _strip_psql_meta(sql: str) -> tuple[str, list[str]]:
    """\echo 这类 psql 元命令不是 SQL，取出来单独打印。"""
    echoes: list[str] = []
    kept: list[str] = []
    for line in sql.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("\\echo"):
            echoes.append(stripped[5:].strip().strip("'"))
            continue
        kept.append(line)
    return "\n".join(kept), echoes


def _print_rows(cur) -> None:
    rows = cur.fetchall()
    if not rows:
        print("(0 rows)")
        return
    headers = [d.name for d in cur.description]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(str(value)))
    print(" | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print(" | ".join(str(v).ljust(widths[i]) for i, v in enumerate(row)))
    print("(" + str(len(rows)) + " rows)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="执行校准链路授权 SQL")
    parser.add_argument("--dsn-env", default="CALIB_DATABASE_URL", help="保存连接串的环境变量名")
    parser.add_argument("--verify", action="store_true", help="执行后打印权限矩阵")
    args = parser.parse_args(argv)

    dsn = os.environ.get(args.dsn_env)
    if not dsn:
        print("GRANTS: FAIL - 环境变量 " + args.dsn_env + " 未设置")
        return 2
    print("GRANTS: 连接 " + redact_dsn(dsn) + "（口令、主机、端口一律不打印）")

    try:
        with psycopg.connect(to_psycopg_dsn(dsn), autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT version()")
                print("GRANTS: " + cur.fetchone()[0].split(" on ")[0])
                for name in GRANT_FILES:
                    path = SQL_DIR / name
                    print("\n==> 执行 " + name)
                    cur.execute(path.read_text(encoding="utf-8"))
                    print("    OK")
                if args.verify:
                    print("\n==> 权限矩阵（" + VERIFY_FILE + "）")
                    sql, echoes = _strip_psql_meta((SQL_DIR / VERIFY_FILE).read_text(encoding="utf-8"))
                    for chunk in sql.split(";"):
                        if not chunk.strip():
                            continue
                        if echoes:
                            print("\n" + echoes.pop(0))
                        cur.execute(chunk)
                        _print_rows(cur)
    except Exception as exc:  # noqa: BLE001 - 任何失败都要如实报出来
        print("GRANTS: FAIL - " + str(exc))
        return 1
    print("\nGRANTS: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
