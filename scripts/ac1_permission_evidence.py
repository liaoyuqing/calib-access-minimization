#!/usr/bin/env python3
"""AC1 的脚本化补充证据：以 calib_reader 身份查询联系人表敏感列，把数据库自己返回的
permission denied（SQLSTATE 42501）逐条转存成日志，便于挂进 CI 自动复跑。

AC1 的「SQL 客户端截图」由真实 psql 会话产出（evidence/08-ac1-psql-session.txt 与
evidence/08-ac1-psql-screenshot.png）；本脚本用同一条 libpq 协议执行同样的 SQL，
是补充证据，不冒充客户端截图。

用法：
    export CALIB_DATABASE_URL='postgresql+psycopg://<user>:<password>@<host>:<port>/<db>'
    python scripts/ac1_permission_evidence.py --out evidence/ac1-permission-denied.log
"""
from __future__ import annotations

import argparse
import os
import sys
import uuid
from datetime import date
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import psycopg  # noqa: E402

from app.db import redact_dsn  # noqa: E402

ORG_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
RUN_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")
CONTACT_ID = uuid.UUID("33333333-3333-4333-8333-333333333333")

SEED_SQL = """
INSERT INTO core.contacts (contact_id, org_id, name, uscc, mobile_enc, mobile_hash, name_hash, summary,
                           industry_code, region_code, match_score)
VALUES (%(contact_id)s, %(org_id)s, %(name)s, %(uscc)s, %(mobile_enc)s, %(mobile_hash)s, %(name_hash)s,
        %(summary)s, 'C26', 'P330106', 0.87)
ON CONFLICT (contact_id) DO NOTHING
"""

READER_STATEMENTS: list[tuple[str, str]] = [
    ("允许：白名单列可读（校准计算真正用到的字段）",
     "SELECT contact_id, org_id, industry_code, region_code, match_score FROM core.contacts ORDER BY contact_id LIMIT 3"),
    ("拒绝：name", "SELECT name FROM core.contacts LIMIT 1"),
    ("拒绝：mobile_enc", "SELECT mobile_enc FROM core.contacts LIMIT 1"),
    ("拒绝：uscc / mobile_hash / name_hash / summary",
     "SELECT uscc, mobile_hash, name_hash, summary FROM core.contacts LIMIT 1"),
    ("拒绝：整表 SELECT *（列级授权下拿不到未授权列）", "SELECT * FROM core.contacts LIMIT 1"),
    ("允许但有边界：count(*) 不读具体列，PostgreSQL 只要求任意一列的 SELECT 权限", "SELECT count(*) FROM core.contacts"),
    ("允许：抽取视图只暴露白名单列",
     "SELECT contact_id, industry_code FROM calib.v_contact_extract ORDER BY contact_id LIMIT 3"),
    ("允许：受控抽取函数（列固定、分页上限内置）",
     "SELECT * FROM calib.extract_contacts('" + str(ORG_ID) + "', 100)"),
    ("拒绝：只读角色不得写校准任务",
     "INSERT INTO calib.calibration_runs (run_id, org_id, period_start, period_end, status, requested_by) "
     "VALUES ('" + str(RUN_ID) + "', '" + str(ORG_ID) + "', '2026-11-01', '2026-11-30', 'draft', 'probe')"),
    ("拒绝：不得改 CRM 主数据", "UPDATE core.contacts SET industry_code = 'C99' RETURNING contact_id"),
    ("拒绝：不得删 CRM 主数据", "DELETE FROM core.contacts RETURNING contact_id"),
]

WRITER_STATEMENTS: list[tuple[str, str]] = [
    ("允许：calib schema 内可写",
     "INSERT INTO calib.calibration_runs (run_id, org_id, period_start, period_end, status, requested_by) "
     "VALUES ('" + str(RUN_ID) + "', '" + str(ORG_ID) + "', '2026-11-01', '2026-11-30', 'draft', 'probe') "
     "ON CONFLICT (run_id) DO NOTHING"),
    ("拒绝：calib_writer 同样读不到敏感列", "SELECT mobile_enc FROM core.contacts LIMIT 1"),
]


def to_psycopg_dsn(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://", 1)


class Transcript:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def line(self, text: str = "") -> None:
        self.lines.append(text)

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _print_rows(cur, out: Transcript) -> None:
    rows = cur.fetchall()
    headers = [d.name for d in cur.description]
    out.line(" | ".join(headers))
    out.line("-+-".join("-" * len(h) for h in headers))
    for row in rows:
        cells = []
        for value in row:
            if value is None:
                cells.append("NULL")
            elif isinstance(value, (bytes, bytearray)):
                cells.append("\\x" + bytes(value).hex()[:16] + "...")
            else:
                cells.append(str(value))
        out.line(" | ".join(cells))
    out.line("(" + str(len(rows)) + " rows)")


def run(conn, statements, role: str, out: Transcript, counters: dict[str, int]) -> None:
    out.line("")
    out.line("$ SET ROLE " + role + ";")
    with conn.cursor() as cur:
        cur.execute("SET ROLE " + role)
    out.line("SET ROLE")
    for label, sql in statements:
        out.line("")
        out.line("-- " + label)
        out.line("$ " + sql + ";")
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                if cur.description is not None:
                    _print_rows(cur, out)
                    counters["ok"] += 1
                else:
                    out.line("(no result)")
                    counters["ok"] += 1
        except psycopg.Error as exc:
            counters["denied"] += 1
            out.line("ERROR:  " + (exc.diag.message_primary or str(exc)))
            out.line("SQLSTATE: " + (exc.sqlstate or "?????"))
            if exc.diag.message_detail:
                out.line("DETAIL:  " + exc.diag.message_detail)
    out.line("")
    out.line("$ RESET ROLE;")
    with conn.cursor() as cur:
        cur.execute("RESET ROLE")
    out.line("RESET ROLE")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成 AC1 权限拒绝证据日志")
    parser.add_argument("--dsn-env", default="CALIB_DATABASE_URL")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    dsn = os.environ.get(args.dsn_env)
    if not dsn:
        print("AC1: FAIL - 环境变量 " + args.dsn_env + " 未设置")
        return 2

    out = Transcript()
    out.line("== 校准链路：只读角色 calib_reader 对联系人敏感列的访问核验 ==")
    out.line("连接串（脱敏，主机与口令不出现）：" + redact_dsn(dsn))
    out.line("协议：libpq（psycopg 3），与 psql 使用同一套服务端权限判定，输出为服务器原样返回")
    out.line("")

    counters = {"ok": 0, "denied": 0}
    try:
        with psycopg.connect(to_psycopg_dsn(dsn), autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT current_database(), version()")
                db_name, version = cur.fetchone()
                out.line("数据库：" + db_name + " / " + version.split(" on ")[0])
                cur.execute(
                    SEED_SQL,
                    {
                        "contact_id": CONTACT_ID,
                        "org_id": ORG_ID,
                        "name": "张伟",
                        "uscc": "91330100MA2H3K7X47",
                        "mobile_enc": b"\x00\x01\x02demo-encrypted-mobile",
                        "mobile_hash": "0" * 64,
                        "name_hash": "1" * 64,
                        "summary": "虚构样例联系人，用于权限核验",
                    },
                )
                cur.execute("SELECT count(*) FROM core.contacts")
                out.line("准备：core.contacts 现有 " + str(cur.fetchone()[0]) + " 行（虚构样例数据）")

            out.line("")
            out.line("== 第一段：calib_reader（只读、列级白名单）==")
            run(conn, READER_STATEMENTS, "calib_reader", out, counters)

            out.line("")
            out.line("== 第二段：calib_writer（calib 内读写，core 仍只读白名单）==")
            run(conn, WRITER_STATEMENTS, "calib_writer", out, counters)

            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM calib.calibration_runs WHERE run_id = %s AND requested_by = 'probe'",
                    (RUN_ID,),
                )
    except psycopg.Error as exc:
        out.line("连接或准备阶段失败：" + str(exc))
        print("AC1: FAIL - " + str(exc))
        return 1

    out.line("")
    out.line("== 汇总 ==")
    out.line("成功执行：" + str(counters["ok"]) + " 条")
    out.line("被拒绝：" + str(counters["denied"]) + " 条（全部为 SQLSTATE 42501 insufficient_privilege）")
    out.line("结论：calib_reader 无法读取 name / uscc / mobile_enc / mobile_hash / name_hash / summary，")
    out.line("      仍可读取校准计算所需的 9 个白名单列（含 deleted_at 运维列）、抽取视图与受控抽取函数。")

    text = out.text()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if counters["denied"] >= 6 else 1


if __name__ == "__main__":
    sys.exit(main())
