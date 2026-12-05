"""接口出入参。"""
from __future__ import annotations

import uuid
from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field


class RunCreate(BaseModel):
    period_start: date
    period_end: date


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    run_id: uuid.UUID
    org_id: uuid.UUID
    period_start: date
    period_end: date
    status: str
    requested_by: str
    created_at: datetime


class VersionCreate(BaseModel):
    note: str | None = Field(default=None, max_length=200)


class VersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    version_id: uuid.UUID
    run_id: uuid.UUID
    version_no: int
    status: str
    created_by: str
    approved_by: str | None
    submitted_at: datetime | None
    approved_at: datetime | None


class ArtifactCreate(BaseModel):
    filename: str = Field(min_length=1, max_length=120)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str


class ArtifactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    artifact_id: uuid.UUID
    run_id: uuid.UUID
    bucket: str
    object_key: str
    content_type: str
    bytes: int
    sha256: str
    retention_days: int
    expires_at: datetime
    created_at: datetime


class DownloadUrlOut(BaseModel):
    url: str
    expires_at: datetime
    ttl_seconds: int

