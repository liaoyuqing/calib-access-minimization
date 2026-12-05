"""校准链路接口：任务、版本、产物。每个入口都绑定一个权限点。"""
from __future__ import annotations

import base64
import binascii
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit as audit_events
from ..config import ARTIFACT_RETENTION_DAYS, DOWNLOAD_URL_TTL_SECONDS
from ..deps import get_audit, get_session, get_store, parse_org_id, require
from ..models import CalibrationArtifact, CalibrationRun, CalibrationVersion
from ..permissions import Permission
from ..schemas import (
    ArtifactCreate,
    ArtifactOut,
    DownloadUrlOut,
    RunCreate,
    RunOut,
    VersionCreate,
    VersionOut,
)
from ..storage import ArtifactLocationError

router = APIRouter(prefix="/api/v1/calibration", tags=["calibration"])

MAX_ARTIFACT_BYTES = 20 * 1024 * 1024


def _not_found(what: str) -> HTTPException:
    return HTTPException(status_code=404, detail={"code": "NOT_FOUND", "resource": what})


def _run_in_scope(session: Session, run_id: uuid.UUID, principal) -> CalibrationRun:
    stmt = select(CalibrationRun).where(
        CalibrationRun.run_id == run_id,
        CalibrationRun.deleted_at.is_(None),
    )
    if not principal.sees_all_orgs():
        stmt = stmt.where(CalibrationRun.org_id == parse_org_id(principal))
    run = session.execute(stmt).scalar_one_or_none()
    if run is None:
        raise _not_found("calibration_run")
    return run


def _version_in_scope(session: Session, version_id: uuid.UUID, principal) -> CalibrationVersion:
    version = session.get(CalibrationVersion, version_id)
    if version is None:
        raise _not_found("calibration_version")
    _run_in_scope(session, version.run_id, principal)
    return version


def _artifact_in_scope(session: Session, artifact_id: uuid.UUID, principal) -> CalibrationArtifact:
    artifact = session.get(CalibrationArtifact, artifact_id)
    if artifact is None:
        raise _not_found("calibration_artifact")
    _run_in_scope(session, artifact.run_id, principal)
    return artifact


@router.post("/runs", response_model=RunOut, status_code=201)
def create_run(
    payload: RunCreate,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.RUN_CREATE)),
    audit=Depends(get_audit),
):
    if payload.period_end < payload.period_start:
        raise HTTPException(status_code=422, detail={"code": "INVALID_PERIOD", "message": "period_end 不能早于 period_start"})
    run = CalibrationRun(
        org_id=parse_org_id(principal),
        period_start=payload.period_start,
        period_end=payload.period_end,
        status="draft",
        requested_by=principal.user_id,
    )
    session.add(run)
    session.commit()
    session.refresh(run)
    audit.emit(
        event="calibration.run.create",
        actor=principal.user_id,
        resource=f"calibration_run:{run.run_id}",
        meta={"org_id": str(run.org_id), "period_start": str(run.period_start), "period_end": str(run.period_end)},
    )
    return run


@router.get("/runs", response_model=list[RunOut])
def list_runs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.RUN_READ)),
):
    stmt = select(CalibrationRun).where(CalibrationRun.deleted_at.is_(None))
    if not principal.sees_all_orgs():
        stmt = stmt.where(CalibrationRun.org_id == parse_org_id(principal))
    stmt = stmt.order_by(CalibrationRun.created_at.desc()).limit(limit).offset(offset)
    return list(session.execute(stmt).scalars())


@router.post("/runs/{run_id}/versions", response_model=VersionOut, status_code=201)
def create_version(
    run_id: uuid.UUID,
    payload: VersionCreate,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.VERSION_MANAGE)),
    audit=Depends(get_audit),
):
    run = _run_in_scope(session, run_id, principal)
    current_max = session.execute(
        select(func.coalesce(func.max(CalibrationVersion.version_no), 0)).where(CalibrationVersion.run_id == run.run_id)
    ).scalar_one()
    version = CalibrationVersion(
        run_id=run.run_id,
        version_no=int(current_max) + 1,
        status="draft",
        created_by=principal.user_id,
    )
    session.add(version)
    session.commit()
    session.refresh(version)
    audit.emit(
        event="calibration.version.create",
        actor=principal.user_id,
        resource=f"calibration_version:{version.version_id}",
        meta={"run_id": str(run.run_id), "version_no": version.version_no},
    )
    return version


@router.post("/versions/{version_id}/submit", response_model=VersionOut)
def submit_version(
    version_id: uuid.UUID,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.VERSION_MANAGE)),
    audit=Depends(get_audit),
):
    version = _version_in_scope(session, version_id, principal)
    if version.status != "draft":
        raise HTTPException(status_code=409, detail={"code": "INVALID_STATE", "status": version.status})
    version.status = "in_review"
    version.submitted_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(version)
    audit.emit(
        event="calibration.version.submit",
        actor=principal.user_id,
        resource=f"calibration_version:{version.version_id}",
    )
    return version


@router.post("/versions/{version_id}/approve", response_model=VersionOut)
def approve_version(
    version_id: uuid.UUID,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.VERSION_APPROVE)),
    audit=Depends(get_audit),
):
    version = _version_in_scope(session, version_id, principal)
    if version.created_by == principal.user_id:
        # 职责分离：能批自己交的版本，双人复核就形同虚设
        audit.emit(
            event="calibration.version.approve",
            actor=principal.user_id,
            resource=f"calibration_version:{version.version_id}",
            decision="deny",
            meta={"reason": "self_approval"},
        )
        raise HTTPException(status_code=403, detail={"code": "SELF_APPROVAL_FORBIDDEN"})
    if version.status != "in_review":
        raise HTTPException(status_code=409, detail={"code": "INVALID_STATE", "status": version.status})
    version.status = "approved"
    version.approved_by = principal.user_id
    version.approved_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(version)
    audit.emit(
        event=audit_events.EVENT_VERSION_APPROVE,
        actor=principal.user_id,
        resource=f"calibration_version:{version.version_id}",
    )
    return version


@router.post("/runs/{run_id}/artifacts", response_model=ArtifactOut, status_code=201)
def upload_artifact(
    run_id: uuid.UUID,
    payload: ArtifactCreate,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.VERSION_MANAGE)),
    store=Depends(get_store),
    audit=Depends(get_audit),
):
    run = _run_in_scope(session, run_id, principal)
    try:
        blob = base64.b64decode(payload.content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail={"code": "BAD_BASE64"}) from exc
    if len(blob) > MAX_ARTIFACT_BYTES:
        raise HTTPException(status_code=413, detail={"code": "ARTIFACT_TOO_LARGE", "limit": MAX_ARTIFACT_BYTES})

    safe_name = "".join(ch for ch in payload.filename if ch.isalnum() or ch in "._-") or "artifact.bin"
    object_key = f"{store.prefix}{run.org_id}/{run.run_id}/{uuid.uuid4().hex}/{safe_name}"
    try:
        stored = store.put(object_key, blob)
    except ArtifactLocationError as exc:
        raise HTTPException(status_code=400, detail={"code": "LOCATION_REJECTED", "message": str(exc)}) from exc

    now = datetime.now(timezone.utc)
    artifact = CalibrationArtifact(
        run_id=run.run_id,
        bucket=stored.bucket,
        object_key=stored.key,
        content_type=payload.content_type,
        bytes=stored.bytes,
        sha256=stored.sha256,
        retention_days=ARTIFACT_RETENTION_DAYS,
        expires_at=now + timedelta(days=ARTIFACT_RETENTION_DAYS),
        created_by=principal.user_id,
    )
    session.add(artifact)
    session.commit()
    session.refresh(artifact)
    audit.emit(
        event=audit_events.EVENT_ARTIFACT_WRITE,
        actor=principal.user_id,
        resource=f"calibration_artifact:{artifact.artifact_id}",
        meta={
            "bucket": artifact.bucket,
            "object_key": artifact.object_key,
            "bytes": artifact.bytes,
            "retention_days": artifact.retention_days,
            "expires_at": artifact.expires_at.isoformat(),
        },
    )
    return artifact


@router.get("/artifacts/{artifact_id}/download-url", response_model=DownloadUrlOut)
def create_download_url(
    artifact_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.RUN_READ)),
    store=Depends(get_store),
    audit=Depends(get_audit),
):
    artifact = _artifact_in_scope(session, artifact_id, principal)
    presigned = store.presign(str(artifact.artifact_id), artifact.object_key, ttl_seconds=DOWNLOAD_URL_TTL_SECONDS)
    audit.emit(
        event=audit_events.EVENT_ARTIFACT_DOWNLOAD_URL,
        actor=principal.user_id,
        resource=f"calibration_artifact:{artifact.artifact_id}",
        meta={
            "bucket": artifact.bucket,
            "object_key": artifact.object_key,
            "ttl_seconds": DOWNLOAD_URL_TTL_SECONDS,
            "expires_at": presigned.expires_at.isoformat(),
            "client_ip": request.client.host if request.client else None,
            "user_agent": request.headers.get("user-agent"),
        },
    )
    return DownloadUrlOut(url=presigned.url, expires_at=presigned.expires_at, ttl_seconds=DOWNLOAD_URL_TTL_SECONDS)


@router.get("/artifacts/{artifact_id}/download")
def download_artifact(
    artifact_id: uuid.UUID,
    request: Request,
    exp: int = Query(...),
    sig: str = Query(...),
    session: Session = Depends(get_session),
    principal=Depends(require(Permission.RUN_READ)),
    store=Depends(get_store),
    audit=Depends(get_audit),
):
    artifact = _artifact_in_scope(session, artifact_id, principal)
    if not store.verify(str(artifact.artifact_id), exp, sig):
        audit.emit(
            event=audit_events.EVENT_ARTIFACT_DENIED,
            actor=principal.user_id,
            resource=f"calibration_artifact:{artifact.artifact_id}",
            decision="deny",
            meta={"reason": "expired_or_bad_signature", "exp": exp},
        )
        raise HTTPException(status_code=403, detail={"code": "LINK_EXPIRED_OR_INVALID"})
    data = store.read(artifact.object_key)
    audit.emit(
        event=audit_events.EVENT_ARTIFACT_DOWNLOAD,
        actor=principal.user_id,
        resource=f"calibration_artifact:{artifact.artifact_id}",
        meta={"bucket": artifact.bucket, "bytes": len(data)},
    )
    return Response(content=data, media_type=artifact.content_type)

