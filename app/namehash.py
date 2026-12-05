"""联系人姓名哈希的密钥装载：只从环境变量读一次，缺失或过短一律拒绝启动。

为什么单独一个模块：
- 密钥不允许出现在命令行参数、配置文件、日志或报告里；只能来自环境变量；
- 中文常见姓名只有几千个，裸 SHA256 可穷举，必须 HMAC 且密钥足够长（>= 32 字节）；
- 任何「缺失就用默认值」的写法都会让密钥退化成公开常量，所以这里没有默认值。
"""
from __future__ import annotations

import hashlib
import os

KEY_ENV = "CALIB_NAME_HASH_KEY"
MIN_KEY_BYTES = 32


class NameHashKeyError(RuntimeError):
    """姓名哈希密钥缺失或不合法。"""


def load_key(environ: dict[str, str] | None = None) -> bytes:
    """读取并校验密钥；失败抛 NameHashKeyError（调用方以退出码 2 结束）。"""
    env = environ if environ is not None else os.environ
    value = env.get(KEY_ENV)
    if value is None or value == "":
        raise NameHashKeyError("MISSING_ENV: " + KEY_ENV)
    raw = value.encode("utf-8")
    if len(raw) < MIN_KEY_BYTES:
        raise NameHashKeyError(
            "环境变量 " + KEY_ENV + " 过短：至少 " + str(MIN_KEY_BYTES) + " 字节，实际 " + str(len(raw)) + " 字节"
        )
    return raw


def key_fingerprint(key: bytes) -> str:
    """只用于日志/报告的可核对标识，不泄露密钥本身。"""
    return hashlib.sha256(key).hexdigest()[:8]
