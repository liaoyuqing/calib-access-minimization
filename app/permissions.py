"""权限点定义与默认角色矩阵。

本文件与迁移 0002_calibration_permissions.py 是同一份事实的两处表达：
迁移负责把权限点写进 S2-IAM 的注册表，这里供应用做鉴权；
tests/test_permissions.py::test_migration_seed_matches_code 会比对两者，避免只改一边。
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Permission(str, Enum):
    RUN_READ = "calibration.run.read"
    RUN_CREATE = "calibration.run.create"
    VERSION_MANAGE = "calibration.version.manage"
    VERSION_APPROVE = "calibration.version.approve"


@dataclass(frozen=True)
class PermissionPoint:
    code: Permission
    module: str
    description: str


PERMISSION_POINTS: tuple[PermissionPoint, ...] = (
    PermissionPoint(
        Permission.RUN_READ,
        "calibration",
        "查看校准任务、版本与产物清单（不含联系方式等敏感列）",
    ),
    PermissionPoint(
        Permission.RUN_CREATE,
        "calibration",
        "新建校准任务并发起一次校准计算",
    ),
    PermissionPoint(
        Permission.VERSION_MANAGE,
        "calibration",
        "创建/提交校准版本，登记校准产物",
    ),
    PermissionPoint(
        Permission.VERSION_APPROVE,
        "calibration",
        "批准校准版本使其对下游生效（不能批准自己提交的版本）",
    ),
)

PERMISSION_BY_CODE: dict[str, Permission] = {p.code.value: p.code for p in PERMISSION_POINTS}

ROLE_LABELS: dict[str, str] = {
    "data_admin": "数据管理员",
    "ops_manager": "运营主管",
    "group_exec": "集团管理层",
    "sys_admin": "系统管理员",
}

# 需求原文：默认授予数据管理员 run.read、run.create、version.manage；
# 运营主管 run.read、version.approve；集团管理层 run.read；系统管理员无。
# 系统管理员为空集合是刻意的：不得因为它是「管理员」就按通配符放行。
DEFAULT_ROLE_GRANTS: dict[str, frozenset[Permission]] = {
    "data_admin": frozenset({Permission.RUN_READ, Permission.RUN_CREATE, Permission.VERSION_MANAGE}),
    "ops_manager": frozenset({Permission.RUN_READ, Permission.VERSION_APPROVE}),
    "group_exec": frozenset({Permission.RUN_READ}),
    "sys_admin": frozenset(),
}

# 职责分离：版本提交人与批准人必须是不同的人（同一人兼任两个权限点时也拦）。
ENFORCE_SEPARATION_OF_DUTIES = True


def permissions_for_roles(roles: frozenset[str] | set[str]) -> frozenset[Permission]:
    """角色集合 → 权限集合。未知角色不授予任何权限，也不做通配符展开。"""
    granted: set[Permission] = set()
    for role in roles:
        granted |= DEFAULT_ROLE_GRANTS.get(role, frozenset())
    return frozenset(granted)


def _self_check() -> None:
    """导入期自检：权限点齐全、系统管理员为空、没有未知角色被写成有权限。"""
    if set(DEFAULT_ROLE_GRANTS) != set(ROLE_LABELS):
        raise AssertionError("DEFAULT_ROLE_GRANTS 与 ROLE_LABELS 的角色集合不一致")
    if DEFAULT_ROLE_GRANTS["sys_admin"]:
        raise AssertionError("系统管理员不应拥有任何校准权限")
    known = {p.code for p in PERMISSION_POINTS}
    for role, perms in DEFAULT_ROLE_GRANTS.items():
        unknown = perms - known
        if unknown:
            raise AssertionError(f"角色 {role} 引用了未注册的权限点 {sorted(p.value for p in unknown)}")


_self_check()

