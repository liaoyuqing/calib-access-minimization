"""姓名哈希密钥：只能来自环境变量，缺失/过短一律拒绝，日志只出现指纹。"""
from __future__ import annotations

import hashlib

import pytest

from app.namehash import KEY_ENV, MIN_KEY_BYTES, NameHashKeyError, key_fingerprint, load_key


def test_missing_key_is_rejected():
    with pytest.raises(NameHashKeyError) as excinfo:
        load_key({})
    assert "MISSING_ENV: " + KEY_ENV in str(excinfo.value)


def test_empty_key_is_rejected():
    with pytest.raises(NameHashKeyError):
        load_key({KEY_ENV: ""})


def test_short_key_is_rejected_with_actual_length():
    with pytest.raises(NameHashKeyError) as excinfo:
        load_key({KEY_ENV: "x" * (MIN_KEY_BYTES - 1)})
    message = str(excinfo.value)
    assert str(MIN_KEY_BYTES) in message
    assert str(MIN_KEY_BYTES - 1) in message


def test_exactly_min_bytes_is_accepted():
    key = load_key({KEY_ENV: "k" * MIN_KEY_BYTES})
    assert len(key) == MIN_KEY_BYTES


def test_fingerprint_is_eight_hex_chars_of_sha256():
    key = b"a" * 32
    fingerprint = key_fingerprint(key)
    assert len(fingerprint) == 8
    assert fingerprint == hashlib.sha256(key).hexdigest()[:8]
    assert all(ch in "0123456789abcdef" for ch in fingerprint)


def test_no_default_key_anywhere():
    # 没有任何环境变量时，模块里也不存在可回落的默认密钥
    import app.namehash as mod

    assert not hasattr(mod, "DEFAULT_KEY")
    assert not hasattr(mod, "FALLBACK_KEY")
