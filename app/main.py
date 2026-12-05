"""FastAPI 入口。

启动：
    uvicorn app.main:app --host <bind> --port <port>
环境变量见 .env.example；本文件不读取、不打印任何口令。
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.engine import Engine

from . import __version__
from .audit import JsonlAuditSink
from .config import Settings
from .db import make_engine, make_session_factory
from .lifecycle import LifecycleConfigError, load_config, validate_structure
from .routes.calibration import router as calibration_router
from .storage import LocalObjectStore, S3ObjectStore

logger = logging.getLogger("calib")


def build_store(settings: Settings):
    if settings.storage_backend == "s3":
        return S3ObjectStore(settings.artifact_bucket, settings.artifact_prefix)
    return LocalObjectStore(
        settings.local_store_root,
        settings.artifact_bucket,
        settings.artifact_prefix,
        settings.presign_secret,
    )


def _startup_checks(settings: Settings) -> None:
    if settings.iam_mode == "stub":
        logger.warning("CALIB_IAM_MODE=stub：身份来自 X-Debug-* 请求头，只可用于本地与测试环境")
    try:
        summary = validate_structure(load_config(), prefix=settings.artifact_prefix)
        logger.info("生命周期结构校验通过：rule_id=%s retention_days=%s", summary["rule_id"], summary["retention_days"])
    except LifecycleConfigError as exc:
        logger.error("生命周期配置未通过校验：%s", exc)


def create_app(
    settings: Settings | None = None,
    engine: Engine | None = None,
    store=None,
    audit=None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    if engine is None and settings.database_url:
        engine = make_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        _startup_checks(settings)
        yield

    app = FastAPI(
        title="Calibration Access Control",
        version=__version__,
        description="会员空间平台 · 校准链路权限与数据最小化（订单 2246）",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine) if engine is not None else None
    app.state.store = store or build_store(settings)
    app.state.audit = audit or JsonlAuditSink(settings.audit_sink)

    app.include_router(calibration_router)

    @app.get("/healthz")
    def healthz():
        return {
            "status": "ok",
            "version": __version__,
            "iam_mode": settings.iam_mode,
            "storage_backend": settings.storage_backend,
            "artifact_bucket": settings.artifact_bucket,
            "artifact_prefix": settings.artifact_prefix,
            "retention_days": settings.retention_days,
            "download_url_ttl_seconds": settings.download_ttl_seconds,
            "database_configured": engine is not None,
        }

    return app


app = create_app()
