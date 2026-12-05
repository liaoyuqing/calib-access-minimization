"""S2-IAM 接口桩：身份解析、数据范围与生产模式下的「调试头失效」。"""
from __future__ import annotations

import pytest

from app.iam import DATA_SCOPE_BY_ROLE, IamAuthError, Principal, resolve_principal
from app.permissions import Permission


def _headers(**kwargs) -> dict[str, str]:
    return {k.replace("_", "-"): v for k, v in kwargs.items()}


def test_principal_from_stub_headers():
    principal = resolve_principal(
        _headers(**{"x-debug-user": "u-1", "x-debug-org": "org-a", "x-debug-roles": "data_admin"})
    )
    assert principal.user_id == "u-1"
    assert principal.org_id == "org-a"
    assert principal.roles == frozenset({"data_admin"})
    assert principal.can(Permission.RUN_CREATE)
    assert not principal.can(Permission.VERSION_APPROVE)
    assert principal.sees_all_orgs() is False


def test_missing_headers_are_rejected():
    with pytest.raises(IamAuthError):
        resolve_principal({})
    with pytest.raises(IamAuthError):
        resolve_principal(_headers(**{"x-debug-user": "u-1", "x-debug-org": "org-a"}))
    with pytest.raises(IamAuthError):
        resolve_principal(_headers(**{"x-debug-user": "u-1", "x-debug-roles": "data_admin"}))


def test_debug_headers_are_ignored_in_jwt_mode():
    """生产模式不认调试头：这是防「演示桩被当后门带进生产」的第一道闸。"""
    with pytest.raises(IamAuthError):
        resolve_principal(
            _headers(**{"x-debug-user": "u-1", "x-debug-org": "org-a", "x-debug-roles": "sys_admin"}),
            iam_mode="jwt",
        )


def test_scope_union_prefers_all():
    principal = resolve_principal(
        _headers(**{"x-debug-user": "u-2", "x-debug-org": "org-a", "x-debug-roles": "data_admin,group_exec"})
    )
    assert principal.data_scope == "all"
    assert principal.sees_all_orgs() is True


def test_unknown_role_scope_is_none():
    principal = resolve_principal(
        _headers(**{"x-debug-user": "u-3", "x-debug-org": "org-a", "x-debug-roles": "intern"})
    )
    assert principal.data_scope == "none"
    assert principal.permissions == frozenset()


def test_role_scope_table_matches_requirement():
    assert DATA_SCOPE_BY_ROLE == {
        "data_admin": "org",
        "ops_manager": "org",
        "group_exec": "all",
        "sys_admin": "none",
    }
