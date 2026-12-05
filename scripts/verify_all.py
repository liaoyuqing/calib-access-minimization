#!/usr/bin/env python3
"""一键复跑本交付的静态与脚本类验收项（不需要数据库）。

    python scripts/verify_all.py

依次执行：
  1) 单元测试（不完全依赖数据库的用例）
  2) 干净样例扫描（期望 0 命中、退出码 0）
  3) 注入样例扫描（期望报警、退出码 3）
  4) 生命周期配置校验（期望 OK、180 天）
每条都打印命令、退出码与判定，末行给出总结。数据库相关的 AC1 见
scripts/ac1_permission_evidence.py 与 tests/test_api_pg.py。
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run(label: str, args: list[str], expect: int, cwd: Path = PROJECT_ROOT) -> bool:
    printable = ["python" if a == sys.executable else a for a in args]
    print("\n== " + label + " ==")
    print("$ " + " ".join(printable))
    completed = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace")
    tail = (completed.stdout + completed.stderr).strip().splitlines()
    for line in tail[-12:]:
        print("  " + line)
    ok = completed.returncode == expect
    print("  退出码=" + str(completed.returncode) + " 期望=" + str(expect) + " -> " + ("PASS" if ok else "FAIL"))
    return ok


def main() -> int:
    python = sys.executable
    results: list[tuple[str, bool]] = []

    results.append(("单测", run("单元测试", [python, "-m", "pytest", "tests", "-q", "-p", "no:warnings",
                                            "--ignore=tests/test_api_pg.py"], 0)))
    results.append(("干净样例", run("干净样例扫描（期望无事发生）",
                                   [python, "scripts/scan_artifacts.py", "samples/clean"], 0)))
    results.append(("注入样例", run("注入样例扫描（期望报警）",
                                   [python, "scripts/scan_artifacts.py", "samples/injected"], 3)))
    results.append(("生命周期", run("生命周期配置校验",
                                   [python, "-m", "app.lifecycle", "--check"], 0)))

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
