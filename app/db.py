"""数据库连接：URL 只来自环境变量，日志里不打印口令。"""
from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def make_engine(database_url: str) -> Engine:
    return create_engine(database_url, pool_pre_ping=True, future=True)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def mask_dsn(dsn: str | None) -> str:
    """把 DSN 里的口令替换成 ***，用于日志（日志会进公开仓库）。"""
    if not dsn:
        return "<unset>"
    if "@" not in dsn:
        return dsn
    head, _, tail = dsn.partition("@")
    if ":" in head:
        scheme_user = head.rsplit(":", 1)[0]
        return f"{scheme_user}:***@{tail}"
    return dsn


_DSN_RE = re.compile(r"^(?P<scheme>[A-Za-z0-9+]+)://(?P<cred>[^@/]*)@(?P<host>[^/]*)(?P<path>/.*)?$")


def redact_dsn(dsn: str | None) -> str:
    """给公开材料用的连接串：口令、主机、端口全部隐去，只留驱动、用户名与库名。

    证据日志会随交付物进公开仓库，任何私网地址或端口都不该出现，所以这里比
    mask_dsn 更严格：主机统一替换成 <db-host>。
    """
    if not dsn:
        return "<unset>"
    match = _DSN_RE.match(dsn)
    if not match:
        return "<hidden>"
    user = match.group("cred").split(":")[0] or "<user>"
    path = match.group("path") or ""
    return f"{match.group('scheme')}://{user}:***@<db-host>{path}"

