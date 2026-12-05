#!/usr/bin/env python3
"""把联系人姓名导出成 HMAC-SHA256 哈希清单，供扫描脚本比对。

为什么不是明文：清单会随审查证据流转，明文姓名本身就是本轮要消除的对象。
为什么需要密钥：没有密钥的裸 SHA256 对中文姓名是可穷举的（常见姓名只有几千个），
等于换了层皮的明文；HMAC 密钥只存在于环境变量里。

用法：
    python scripts/export_name_hashes.py --names names.txt --out var/name_hashes.txt

names.txt：一行一个姓名，允许 # 注释与空行。
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.namehash import NameHashKeyError, key_fingerprint, load_key  # noqa: E402
from scripts.scan_artifacts import name_hmac, normalize_text  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="导出联系人姓名 HMAC 清单")
    parser.add_argument("--names", required=True, help="姓名清单文件，一行一个")
    parser.add_argument("--out", required=True, help="输出的哈希清单路径")
    parser.add_argument("--key-env", default="CALIB_NAME_HASH_KEY", help="保存 HMAC 密钥的环境变量名")
    args = parser.parse_args(argv)

    if args.key_env != "CALIB_NAME_HASH_KEY":
        print("HASHES: FAIL - 密钥环境变量名固定为 CALIB_NAME_HASH_KEY（不接受自定义名，避免绕过长度校验）")
        return 2
    try:
        key = load_key()
    except NameHashKeyError as exc:
        print("HASHES: FAIL - " + str(exc))
        return 2

    names_path = Path(args.names)
    if not names_path.is_file():
        print("HASHES: FAIL - 姓名清单不存在：" + str(names_path))
        return 2

    digests: list[str] = []
    seen: set[str] = set()
    for line in names_path.read_text(encoding="utf-8").splitlines():
        name = line.strip()
        if not name or name.startswith("#"):
            continue
        digest = name_hmac(name, key)
        if digest in seen:
            continue
        seen.add(digest)
        digests.append(digest)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = "# 联系人姓名 HMAC-SHA256 清单（由 scripts/export_name_hashes.py 生成）\n"
    header += "# 归一化规则：NFKC + 去空白 + casefold；密钥只存在于环境变量 " + args.key_env + "\n"
    out_path.write_text(header + "\n".join(digests) + "\n", encoding="utf-8")
    print(
        "HASHES: key_fingerprint=" + key_fingerprint(key) + " digests=" + str(len(digests)) + " -> " + str(out_path)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
