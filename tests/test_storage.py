"""产物存储：桶/前缀白名单、固定 1 小时链接、签名校验。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.config import DOWNLOAD_URL_TTL_SECONDS
from app.storage import ArtifactLocationError, LocalObjectStore, S3ObjectStore, validate_artifact_location

BUCKET = "customer-calib-bucket"
PREFIX = "calibration/"


def _validate(key: str) -> None:
    validate_artifact_location(BUCKET, key, allowed_bucket=BUCKET, required_prefix=PREFIX)


def test_accepts_key_inside_prefix():
    _validate("calibration/org-1/run-1/ab/model.csv")


@pytest.mark.parametrize(
    "key",
    [
        "exports/org-1/model.csv",          # 前缀外
        "/calibration/org-1/model.csv",     # 绝对路径
        "calibration\\org-1\\model.csv",  # 反斜杠（Windows 路径混入）
        "calibration/../core/contacts.csv", # 目录穿越
        "calibration/org-1//model.csv",     # 空段
        "calibration/org-1/mo del.csv",     # 非法字符
    ],
)
def test_rejects_bad_keys(key: str):
    with pytest.raises(ArtifactLocationError):
        _validate(key)


def test_rejects_other_bucket():
    with pytest.raises(ArtifactLocationError):
        validate_artifact_location("someone-else", "calibration/a.csv", allowed_bucket=BUCKET, required_prefix=PREFIX)


def test_rejects_too_long_key():
    with pytest.raises(ArtifactLocationError):
        _validate("calibration/" + "a" * 600)


def test_ttl_is_fixed_one_hour():
    assert DOWNLOAD_URL_TTL_SECONDS == 3600


def test_local_store_roundtrip_and_signature(tmp_path: Path):
    store = LocalObjectStore(tmp_path, BUCKET, PREFIX, "test-secret")
    stored = store.put("calibration/org-1/run-1/ab/model.csv", b"contact_id,score\n")
    assert stored.bytes == 17
    assert store.read(stored.key) == b"contact_id,score\n"

    presigned = store.presign("artifact-1", stored.key)
    assert presigned.ttl_seconds == 3600
    exp = int(presigned.expires_at.timestamp())
    assert store.verify("artifact-1", exp, presigned.signature) is True

    # 篡改签名、篡改到期时间、过期，全部拒绝
    assert store.verify("artifact-1", exp, "0" * 40) is False
    assert store.verify("artifact-1", exp + 1, presigned.signature) is False
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    assert store.verify("artifact-1", exp, presigned.signature, now=later) is False


def test_local_store_refuses_write_outside_prefix(tmp_path: Path):
    store = LocalObjectStore(tmp_path, BUCKET, PREFIX, "test-secret")
    with pytest.raises(ArtifactLocationError):
        store.put("exports/model.csv", b"x")


class _FakeS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.put_calls: list[dict] = []
        self.presign_calls: list[dict] = []

    def put_object(self, **kwargs):
        self.put_calls.append(kwargs)
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"]

    def get_object(self, **kwargs):
        payload = self.objects[(kwargs["Bucket"], kwargs["Key"])]

        class _Body:
            def read(self) -> bytes:
                return payload

        return {"Body": _Body()}

    def generate_presigned_url(self, operation, Params, ExpiresIn):
        self.presign_calls.append({"operation": operation, "params": Params, "expires_in": ExpiresIn})
        return "https://object-storage.example/" + Params["Key"] + "?expires=" + str(ExpiresIn)


def test_s3_store_encrypts_and_presigns_one_hour():
    client = _FakeS3()
    store = S3ObjectStore(BUCKET, PREFIX, client=client)
    key = "calibration/org-1/run-1/ab/model.parquet"
    stored = store.put(key, b"PAR1")
    assert stored.sha256
    assert client.put_calls[0]["ServerSideEncryption"] == "AES256"
    assert client.put_calls[0]["Bucket"] == BUCKET

    presigned = store.presign("artifact-1", key)
    assert client.presign_calls[0]["expires_in"] == 3600
    assert presigned.ttl_seconds == 3600
    assert store.read(key) == b"PAR1"


def test_s3_store_rejects_key_outside_prefix():
    store = S3ObjectStore(BUCKET, PREFIX, client=_FakeS3())
    with pytest.raises(ArtifactLocationError):
        store.put("exports/x.csv", b"x")
