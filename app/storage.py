"""产物存储：只允许写入客户自有对象存储的指定桶与前缀，链接有效期固定 1 小时。

两个后端：
  - local：本地文件系统 + HMAC 签名 URL，开发与测试用（不需要云凭据）；
  - s3   ：S3 兼容对象存储的预签名 URL，生产用（需要 boto3 与实例角色）。
两者对上层暴露同一套接口，业务代码不分支。
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import DOWNLOAD_URL_TTL_SECONDS

_SAFE_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


class ArtifactLocationError(ValueError):
    """目标桶或对象键不在允许范围内。"""


def validate_artifact_location(
    bucket: str,
    key: str,
    *,
    allowed_bucket: str,
    required_prefix: str,
) -> None:
    """拒绝一切「写到别的桶」「写到桶外路径」的尝试。"""
    if not bucket or not key:
        raise ArtifactLocationError("bucket 与 object_key 都不能为空")
    if bucket != allowed_bucket:
        raise ArtifactLocationError(f"产物只能写指定桶 {allowed_bucket!r}，收到 {bucket!r}")
    if not key.startswith(required_prefix):
        raise ArtifactLocationError(f"产物只能写指定前缀 {required_prefix!r}，收到 {key!r}")
    if key.startswith("/") or "\\" in key:
        raise ArtifactLocationError("对象键不允许绝对路径或反斜杠")
    if any(part in ("", ".", "..") for part in key.split("/")):
        raise ArtifactLocationError("对象键不允许空段、. 或 ..")
    if not _SAFE_KEY.match(key):
        raise ArtifactLocationError("对象键只允许字母、数字、点、下划线、短横线与斜杠")
    if len(key) > 512:
        raise ArtifactLocationError("对象键超过 512 字符")


@dataclass(frozen=True)
class StoredObject:
    bucket: str
    key: str
    sha256: str
    bytes: int


@dataclass(frozen=True)
class PresignedUrl:
    url: str
    expires_at: datetime
    ttl_seconds: int
    signature: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LocalObjectStore:
    """本地对象存储替身：目录结构模拟桶 + 前缀，链接用 HMAC 签名并带过期时间。"""

    backend = "local"

    def __init__(self, root: Path, bucket: str, prefix: str, secret: str) -> None:
        self.root = Path(root)
        self.bucket = bucket
        self.prefix = prefix
        self._secret = secret.encode("utf-8")

    def _path(self, key: str) -> Path:
        validate_artifact_location(self.bucket, key, allowed_bucket=self.bucket, required_prefix=self.prefix)
        return self.root / self.bucket / key

    def put(self, key: str, data: bytes) -> StoredObject:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return StoredObject(bucket=self.bucket, key=key, sha256=_sha256(data), bytes=len(data))

    def read(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def _sign(self, artifact_id: str, exp: int) -> str:
        msg = f"{artifact_id}:{exp}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()[:40]

    def presign(
        self,
        artifact_id: str,
        object_key: str,
        *,
        ttl_seconds: int = DOWNLOAD_URL_TTL_SECONDS,
        now: datetime | None = None,
    ) -> PresignedUrl:
        now = now or datetime.now(timezone.utc)
        exp_dt = now + timedelta(seconds=ttl_seconds)
        exp = int(exp_dt.timestamp())
        sig = self._sign(artifact_id, exp)
        url = f"/api/v1/calibration/artifacts/{artifact_id}/download?exp={exp}&sig={sig}"
        return PresignedUrl(url=url, expires_at=exp_dt, ttl_seconds=ttl_seconds, signature=sig)

    def verify(self, artifact_id: str, exp: int, sig: str, *, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        if exp < int(now.timestamp()):
            return False
        return hmac.compare_digest(self._sign(artifact_id, exp), sig)


class S3ObjectStore:
    """S3 兼容对象存储：预签名 URL 由对象存储签发，有效期同样固定 1 小时。"""

    backend = "s3"

    def __init__(self, bucket: str, prefix: str, client: Any | None = None) -> None:
        self.bucket = bucket
        self.prefix = prefix
        self._client = client

    @property
    def client(self) -> Any:
        if self._client is None:
            import boto3  # 只有 s3 后端才需要 boto3

            self._client = boto3.client("s3")
        return self._client

    def put(self, key: str, data: bytes) -> StoredObject:
        validate_artifact_location(self.bucket, key, allowed_bucket=self.bucket, required_prefix=self.prefix)
        self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=data,
            ServerSideEncryption="AES256",
        )
        return StoredObject(bucket=self.bucket, key=key, sha256=_sha256(data), bytes=len(data))

    def read(self, key: str) -> bytes:
        validate_artifact_location(self.bucket, key, allowed_bucket=self.bucket, required_prefix=self.prefix)
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()

    def presign(
        self,
        artifact_id: str,
        object_key: str,
        *,
        ttl_seconds: int = DOWNLOAD_URL_TTL_SECONDS,
        now: datetime | None = None,
    ) -> PresignedUrl:
        now = now or datetime.now(timezone.utc)
        url = self.client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": object_key},
            ExpiresIn=ttl_seconds,
        )
        return PresignedUrl(
            url=url,
            expires_at=now + timedelta(seconds=ttl_seconds),
            ttl_seconds=ttl_seconds,
            signature="",
        )

