"""接口级联调：权限点拦截、职责分离、产物桶白名单、1 小时链接、审计留痕。

这些用例需要真实 PostgreSQL（列级授权、UUID、timestamptz 都依赖真实数据库行为），
所以默认跳过；设置 CALIB_TEST_DSN 后运行：

    CALIB_TEST_DSN='postgresql+psycopg://<user>:<password>@<host>:<port>/<db>' \
        python -m pytest tests/test_api_pg.py -q

数据库需已执行 alembic upgrade head（脚本 scripts/run_evidence.py 会先跑迁移）。
"""
from __future__ import annotations

import base64
import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest

DSN = os.environ.get("CALIB_TEST_DSN")

pytestmark = pytest.mark.skipif(not DSN, reason="需要 CALIB_TEST_DSN 指向已迁移的 PostgreSQL")

fastapi_testclient = pytest.importorskip("fastapi.testclient")
TestClient = fastapi_testclient.TestClient

from app.audit import InMemoryAuditSink  # noqa: E402
from app.config import Settings  # noqa: E402
from app.db import make_engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.storage import LocalObjectStore  # noqa: E402


@pytest.fixture()
def org_id() -> str:
    return str(uuid.uuid4())


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CALIB_DATABASE_URL", DSN)
    monkeypatch.setenv("CALIB_STORAGE_BACKEND", "local")
    monkeypatch.setenv("CALIB_LOCAL_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("CALIB_AUDIT_SINK", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("CALIB_ARTIFACT_BUCKET", "customer-calib-bucket")
    monkeypatch.setenv("CALIB_IAM_MODE", "stub")
    settings = Settings.from_env()
    engine = make_engine(DSN)
    store = LocalObjectStore(settings.local_store_root, settings.artifact_bucket, settings.artifact_prefix, "test-secret")
    audit = InMemoryAuditSink()
    app = create_app(settings=settings, engine=engine, store=store, audit=audit)
    with TestClient(app) as test_client:
        test_client.audit = audit
        yield test_client
    engine.dispose()


def headers(org_id: str, roles: str, user: str) -> dict[str, str]:
    return {"X-Debug-User": user, "X-Debug-Org": org_id, "X-Debug-Roles": roles}


def test_healthz_exposes_hard_limits(client):
    body = client.get("/healthz").json()
    assert body["retention_days"] == 180
    assert body["download_url_ttl_seconds"] == 3600
    assert body["iam_mode"] == "stub"


def test_missing_identity_is_401(client):
    response = client.get("/api/v1/calibration/runs")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "UNAUTHENTICATED"


def test_group_exec_cannot_create_run(client, org_id):
    response = client.post(
        "/api/v1/calibration/runs",
        json={"period_start": "2026-11-01", "period_end": "2026-11-30"},
        headers=headers(org_id, "group_exec", "u-exec"),
    )
    assert response.status_code == 403
    assert response.json()["detail"] == {
        "code": "PERMISSION_DENIED",
        "permission": "calibration.run.create",
    }


def test_sys_admin_has_no_calibration_permission(client, org_id):
    response = client.get("/api/v1/calibration/runs", headers=headers(org_id, "sys_admin", "u-root"))
    assert response.status_code == 403
    assert response.json()["detail"]["permission"] == "calibration.run.read"


def test_full_flow_with_separation_of_duties(client, org_id):
    admin = headers(org_id, "data_admin", "u-data-admin")
    ops = headers(org_id, "ops_manager", "u-ops")

    created = client.post(
        "/api/v1/calibration/runs",
        json={"period_start": "2026-11-01", "period_end": "2026-11-30"},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["run_id"]

    listed = client.get("/api/v1/calibration/runs", headers=admin)
    assert listed.status_code == 200
    assert run_id in [row["run_id"] for row in listed.json()]

    version = client.post("/api/v1/calibration/runs/" + run_id + "/versions", json={}, headers=admin)
    assert version.status_code == 201
    assert version.json()["version_no"] == 1
    second = client.post("/api/v1/calibration/runs/" + run_id + "/versions", json={}, headers=admin)
    assert second.json()["version_no"] == 2
    version_id = version.json()["version_id"]

    assert client.post("/api/v1/calibration/versions/" + version_id + "/submit", headers=admin).status_code == 200
    approved = client.post("/api/v1/calibration/versions/" + version_id + "/approve", headers=ops)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_by"] == "u-ops"

    events = [event["event"] for event in client.audit.events]
    assert "calibration.version.approve" in events


def test_self_approval_is_blocked_and_audited(client, org_id):
    both = headers(org_id, "data_admin,ops_manager", "u-both")
    run_id = client.post(
        "/api/v1/calibration/runs",
        json={"period_start": "2026-11-01", "period_end": "2026-11-30"},
        headers=both,
    ).json()["run_id"]
    version_id = client.post("/api/v1/calibration/runs/" + run_id + "/versions", json={}, headers=both).json()["version_id"]
    client.post("/api/v1/calibration/versions/" + version_id + "/submit", headers=both)

    response = client.post("/api/v1/calibration/versions/" + version_id + "/approve", headers=both)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "SELF_APPROVAL_FORBIDDEN"

    denials = [e for e in client.audit.events if e["event"] == "calibration.version.approve" and e["decision"] == "deny"]
    assert denials and denials[0]["meta"]["reason"] == "self_approval"


def test_org_isolation_between_tenants(client, org_id):
    other_org = str(uuid.uuid4())
    admin = headers(org_id, "data_admin", "u-tenant-a")
    run_id = client.post(
        "/api/v1/calibration/runs",
        json={"period_start": "2026-11-01", "period_end": "2026-11-30"},
        headers=admin,
    ).json()["run_id"]

    foreign = client.get("/api/v1/calibration/runs", headers=headers(other_org, "data_admin", "u-tenant-b"))
    assert foreign.status_code == 200
    assert run_id not in [row["run_id"] for row in foreign.json()]

    # 集团管理层是全局范围，能看到
    exec_view = client.get("/api/v1/calibration/runs", headers=headers(org_id, "group_exec", "u-exec"))
    assert run_id in [row["run_id"] for row in exec_view.json()]


def test_artifact_upload_retention_and_download(client, org_id):
    admin = headers(org_id, "data_admin", "u-data-admin")
    run_id = client.post(
        "/api/v1/calibration/runs",
        json={"period_start": "2026-11-01", "period_end": "2026-11-30"},
        headers=admin,
    ).json()["run_id"]

    payload = b"contact_id,industry_code\nc-1,C26\n"
    upload = client.post(
        "/api/v1/calibration/runs/" + run_id + "/artifacts",
        json={
            "filename": "result.csv",
            "content_type": "text/csv",
            "content_base64": base64.b64encode(payload).decode(),
        },
        headers=admin,
    )
    assert upload.status_code == 201, upload.text
    artifact = upload.json()
    assert artifact["object_key"].startswith("calibration/" + org_id + "/" + run_id + "/")
    assert artifact["retention_days"] == 180
    assert artifact["bucket"] == "customer-calib-bucket"
    assert artifact["sha256"] == hashlib.sha256(payload).hexdigest()

    expires = datetime.fromisoformat(artifact["expires_at"])
    remaining = expires - datetime.now(timezone.utc)
    assert timedelta(days=179) < remaining <= timedelta(days=181)

    url_info = client.get("/api/v1/calibration/artifacts/" + artifact["artifact_id"] + "/download-url", headers=admin)
    assert url_info.status_code == 200
    assert url_info.json()["ttl_seconds"] == 3600
    url = url_info.json()["url"]
    assert "exp=" in url and "sig=" in url

    download = client.get(url, headers=admin)
    assert download.status_code == 200
    assert download.content == payload

    tampered = url.replace("sig=", "sig=0")
    assert client.get(tampered, headers=admin).status_code == 403
    assert any(e["event"] == "calibration.artifact.denied" for e in client.audit.events)

    url_events = [e for e in client.audit.events if e["event"] == "calibration.artifact.download_url"]
    assert url_events[0]["meta"]["ttl_seconds"] == 3600
    assert "client_ip" in url_events[0]["meta"]


def test_jwt_mode_refuses_debug_headers(tmp_path, monkeypatch):
    monkeypatch.setenv("CALIB_DATABASE_URL", DSN)
    monkeypatch.setenv("CALIB_LOCAL_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("CALIB_AUDIT_SINK", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("CALIB_IAM_MODE", "jwt")
    settings = Settings.from_env()
    engine = make_engine(DSN)
    app = create_app(settings=settings, engine=engine, store=LocalObjectStore(tmp_path / "store", "b", "calibration/", "s"))
    with TestClient(app) as test_client:
        response = test_client.get(
            "/api/v1/calibration/runs",
            headers={"X-Debug-User": "u", "X-Debug-Org": str(uuid.uuid4()), "X-Debug-Roles": "data_admin"},
        )
    engine.dispose()
    assert response.status_code == 501
    assert response.json()["detail"]["code"] == "IAM_NOT_WIRED"
