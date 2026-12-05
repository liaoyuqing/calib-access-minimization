"""运行配置：只从环境变量读取，不落盘、不写进仓库。"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# 这两项刻意不从环境变量读取：保留期与链接有效期是硬约束，
# 如果做成可配置项，现场很容易用 env 把它们改大，数据最小化就名存实亡。
ARTIFACT_RETENTION_DAYS = 180
DOWNLOAD_URL_TTL_SECONDS = 3600

SUPPORTED_IAM_MODES = ("stub", "jwt")


class ConfigError(RuntimeError):
    """配置缺失或非法。"""


def _env(name: str, default: str | None = None, *, required: bool = False) -> str | None:
    value = os.environ.get(name, default)
    if required and not value:
        raise ConfigError(f"缺少必需的环境变量 {name}")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str | None
    artifact_bucket: str
    artifact_prefix: str
    storage_backend: str
    local_store_root: Path
    presign_secret: str
    name_hash_key: str | None
    audit_sink: Path
    iam_mode: str
    retention_days: int = ARTIFACT_RETENTION_DAYS
    download_ttl_seconds: int = DOWNLOAD_URL_TTL_SECONDS

    @classmethod
    def from_env(cls) -> "Settings":
        iam_mode = (_env("CALIB_IAM_MODE", "stub") or "stub").strip().lower()
        if iam_mode not in SUPPORTED_IAM_MODES:
            raise ConfigError(f"CALIB_IAM_MODE 只能是 {SUPPORTED_IAM_MODES}，收到 {iam_mode!r}")
        backend = (_env("CALIB_STORAGE_BACKEND", "local") or "local").strip().lower()
        if backend not in ("local", "s3"):
            raise ConfigError("CALIB_STORAGE_BACKEND 只能是 local 或 s3")
        prefix = _env("CALIB_ARTIFACT_PREFIX", "calibration/") or "calibration/"
        if not prefix.endswith("/"):
            prefix += "/"
        return cls(
            database_url=_env("CALIB_DATABASE_URL"),
            artifact_bucket=_env("CALIB_ARTIFACT_BUCKET", "calib-artifacts") or "calib-artifacts",
            artifact_prefix=prefix,
            storage_backend=backend,
            local_store_root=Path(_env("CALIB_LOCAL_STORE", str(PROJECT_ROOT / "var" / "objectstore")) or "var/objectstore"),
            presign_secret=_env("CALIB_PRESIGN_SECRET", "dev-only-presign-secret") or "dev-only-presign-secret",
            name_hash_key=_env("CALIB_NAME_HASH_KEY"),
            audit_sink=Path(_env("CALIB_AUDIT_SINK", str(PROJECT_ROOT / "var" / "audit" / "audit.jsonl")) or "var/audit/audit.jsonl"),
            iam_mode=iam_mode,
        )

