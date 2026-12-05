"""FastAPI 依赖：配置、会话、身份、对象存储与审计。"""
from __future__ import annotations

import uuid
from typing import Callable, Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .config import Settings
from .iam import IamAuthError, Principal, resolve_principal
from .permissions import Permission


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_session(request: Request) -> Iterator[Session]:
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise HTTPException(status_code=503, detail={"code": "DB_NOT_CONFIGURED", "message": "CALIB_DATABASE_URL 未配置"})
    session: Session = factory()
    try:
        yield session
    finally:
        session.close()


def get_store(request: Request):
    return request.app.state.store


def get_audit(request: Request):
    return request.app.state.audit


def get_principal(request: Request, settings: Settings = Depends(get_settings)) -> Principal:
    if settings.iam_mode != "stub":
        raise HTTPException(
            status_code=501,
            detail={
                "code": "IAM_NOT_WIRED",
                "message": "jwt 模式需要接入 S2-IAM 的令牌校验；调试头在该模式下不被接受",
            },
        )
    try:
        return resolve_principal(request.headers, iam_mode=settings.iam_mode)
    except IamAuthError as exc:
        raise HTTPException(status_code=401, detail={"code": "UNAUTHENTICATED", "message": str(exc)}) from exc


def require(permission: Permission) -> Callable[..., Principal]:
    """依赖工厂：缺少权限点即 403，并在 detail 里写清缺的是哪一个。"""

    def _dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.can(permission):
            raise HTTPException(
                status_code=403,
                detail={"code": "PERMISSION_DENIED", "permission": permission.value},
            )
        return principal

    return _dependency


def parse_org_id(principal: Principal) -> uuid.UUID:
    try:
        return uuid.UUID(principal.org_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"code": "BAD_ORG_ID", "message": "org_id 需要是 UUID"}) from exc

