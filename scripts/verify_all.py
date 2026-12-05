#!/usr/bin/env python3
"""一键复跑本交付的静态与脚本类验收项（不需要数据库）。

    python scripts/verify_all.py

依次执行：
  1) 单元测试（不需要数据库的用例）
  2) 视图 / 函数权限边界静态检查（期望 0）
  3) 干净样例扫描（期望 0 命中、退出码 0）
  4) 注入样例扫描（期望报警、退出码 3）
  5) 生命周期结构校验，不设环境变量（期望 MISSING_ENV、退出码 2）
  6) 生命周期结构校验，设 CALIB_ARTIFACT_BUCKET（期望 0）
  7) 生命周期 dry-run（期望 0，只算不删）
每条都打印命令、退出码与判定，末行给出总结。数据库相关的 AC1 见
scripts/ac1_permission_evidence.py、scripts/check_view_security.py 与 tests/test_api_pg.py。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run(
    label: str,
    args: list[str],
    expect: int,
    cwd: Path = PROJECT_ROOT,
    env: dict[str, str | None] | None = None,
    expect_text: str | None = None,
) -> bool:
    printable = ["python" if a == sys.executable else a for a in args]
    print("\n== " + label + " ==")
    child_env = dict(os.environ)
    prefix = ""
    if env is not None:
        for key, value in env.items():
            if value is None:
                child_env.pop(key, None)
            else:
                child_env[key] = value
        prefix = " ".join((f"{k}={v}" if v is not None else f"unset {k}") for k, v in env.items()) + " "
        print("$ " + prefix + " ".join(printable))
    else:
        print("$ " + " ".join(printable))
    completed = subprocess.run(
        args,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=child_env,
    )
    combined = completed.stdout + completed.stderr
    tail = combined.strip().splitlines()
    for line in tail[-12:]:
        print("  " + line)
    ok = completed.returncode == expect
    if ok and expect_text is not None and expect_text not in combined:
        ok = False
        print("  缺少期望输出：" + expect_text)
    print("  退出码=" + str(completed.returncode) + " 期望=" + str(expect) + " -> " + ("PASS" if ok else "FAIL"))
    return ok


def main() -> int:
    python = sys.executable
    results: list[tuple[str, bool]] = []

    results.append(("单测", run("单元测试", [python, "-m", "pytest", "tests", "-q", "-p", "no:warnings",
                                            "--ignore=tests/test_api_pg.py"], 0)))
    results.append(("视图安全", run("视图 / 函数权限边界",
                                   [python, "scripts/check_view_security.py", "--sql-only"], 0,
                                   expect_text="VIEW-SECURITY: OK")))
    results.append(("干净样例", run("干净样例扫描（期望无事发生）",
                                   [python, "scripts/scan_artifacts.py", "samples/clean"], 0)))
    results.append(("注入样例", run("注入样例扫描（期望报警）",
                                   [python, "scripts/scan_artifacts.py", "samples/injected"], 3)))
    results.append(("生命周期-缺env", run(
        "生命周期结构校验（未注入桶名，期望拒绝）",
        [python, "-m", "app.lifecycle", "--check"], 2,
        env={"CALIB_ARTIFACT_BUCKET": None}, expect_text="MISSING_ENV: CALIB_ARTIFACT_BUCKET")))
    results.append(("生命周期-有env", run(
        "生命周期结构校验（注入虚构桶名，期望通过）",
        [python, "-m", "app.lifecycle", "--check"], 0,
        env={"CALIB_ARTIFACT_BUCKET": "calib-artifacts-demo"}, expect_text="LIFECYCLE: OK")))
    results.append(("生命周期-dry-run", run(
        "生命周期 dry-run（只算不删）",
        [python, "-m", "app.lifecycle", "--apply", "--dry-run",
         "--objects-manifest", "config/sample-objects-manifest.json"], 0,
        env={"CALIB_ARTIFACT_BUCKET": "calib-artifacts-demo"}, expect_text="DRY-RUN: no object deleted")))

    print("\n== 总结 ==")
    for name, ok in results:
        print("  " + ("PASS" if ok else "FAIL") + "  " + name)
    failed = [name for name, ok in results if not ok]
    if failed:
        print("VERIFY: FAIL - " + ", ".join(failed))
        return 1
    print("VERIFY: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
