"""权限点与默认角色矩阵：需求原文是唯一事实来源，迁移与代码必须一致。"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from app.permissions import (
    DEFAULT_ROLE_GRANTS,
    ENFORCE_SEPARATION_OF_DUTIES,
    PERMISSION_POINTS,
    ROLE_LABELS,
    Permission,
    permissions_for_roles,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MIGRATION = PROJECT_ROOT / "migrations" / "versions" / "0002_calibration_permissions.py"


def _load_migration():
    spec = importlib.util.spec_from_file_location("migration_0002", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_four_permission_codes_exactly():
    assert {p.code.value for p in PERMISSION_POINTS} == {
        "calibration.run.read",
        "calibration.run.create",
        "calibration.version.manage",
        "calibration.version.approve",
    }


def test_default_grants_match_requirement_text():
    expected = {
        "data_admin": {
            Permission.RUN_READ,
            Permission.RUN_CREATE,
            Permission.VERSION_MANAGE,
        },
        "ops_manager": {Permission.RUN_READ, Permission.VERSION_APPROVE},
        "group_exec": {Permission.RUN_READ},
        "sys_admin": set(),
    }
    assert {role: set(perms) for role, perms in DEFAULT_ROLE_GRANTS.items()} == expected


def test_sys_admin_has_no_calibration_permission():
    assert DEFAULT_ROLE_GRANTS["sys_admin"] == frozenset()
    assert permissions_for_roles({"sys_admin"}) == frozenset()


def test_unknown_role_gets_nothing_and_no_wildcard():
    assert permissions_for_roles({"some_new_role"}) == frozenset()
    assert permissions_for_roles({"*"}) == frozenset()


def test_multi_role_is_union_not_intersection():
    granted = permissions_for_roles({"data_admin", "ops_manager"})
    assert granted == {
        Permission.RUN_READ,
        Permission.RUN_CREATE,
        Permission.VERSION_MANAGE,
        Permission.VERSION_APPROVE,
    }


def test_role_labels_cover_all_default_grant_roles():
    assert set(ROLE_LABELS) == set(DEFAULT_ROLE_GRANTS)


def test_separation_of_duties_is_enforced():
    assert ENFORCE_SEPARATION_OF_DUTIES is True


def test_migration_seed_matches_code():
    """迁移里冻结的权限点与默认授予，必须与 app/permissions.py 完全一致。"""
    migration = _load_migration()
    migrated_points = {(code, module, description) for code, module, description in migration.PERMISSION_POINTS}
    code_points = {(p.code.value, p.module, p.description) for p in PERMISSION_POINTS}
    assert migrated_points == code_points

    migrated_grants = {(role, code) for role, code, _note in migration.DEFAULT_ROLE_GRANTS}
    code_grants = {
        (role, permission.value)
        for role, perms in DEFAULT_ROLE_GRANTS.items()
        for permission in perms
    }
    assert migrated_grants == code_grants


def test_permission_points_descriptions_are_chinese_and_nonempty():
    for point in PERMISSION_POINTS:
        assert len(point.description) >= 8
        assert any("\u4e00" <= ch <= "\u9fff" for ch in point.description)
