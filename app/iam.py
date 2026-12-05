"""S2-IAM 接口桩：身份、角色与数据范围。

对接点（README「与既有系统的对接点」一节另有说明）：
  生产环境应由 S2-IAM 签发并校验的 JWT 提供 user_id / org_id / roles / data_scope；
  本文件把「角色 → 权限」和「角色 → 数据范围」固化下来，测试与本地运行不依赖外部服务。
v1 阶段用请求头 X-Debug-* 传入身份，仅在 CALIB_IAM_MODE=stub 时启用；
CALIB_IAM_MODE=jwt 时任何 X-Debug-* 头一律不认，直接 501，避免演示桩被当成后门带进生产。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .permissions import Permission, permissions_for_roles

DATA_SCOPE_BY_ROLE: dict[str, str] = {
    "data_admin": "org",
    "ops_manager": "org",
    "group_exec": "all",
    "sys_admin": "none",
}


class IamAuthError(RuntimeError):
    """身份缺失或不合法。"""


@dataclass(frozen=True)
class Principal:
    user_id: str
    org_id: str
    roles: frozenset[str]
    data_scope: str

    @property
    def permissions(self) -> frozenset[Permission]:
        return permissions_for_roles(self.roles)

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions

    def sees_all_orgs(self) -> bool:
        return self.data_scope == "all"


def _scope_for(roles: frozenset[str]) -> str:
    """多角色取并集：只要有一个角色是全局范围，就是 all；否则 org；都没有则 none。"""
    scopes = {DATA_SCOPE_BY_ROLE.get(role, "none") for role in roles}
    if "all" in scopes:
        return "all"
    if "org" in scopes:
        return "org"
    return "none"


def resolve_principal(headers: Mapping[str, str], *, iam_mode: str = "stub") -> Principal:
    """从请求头还原身份。生产模式不认这些头。"""
    if iam_mode != "stub":
        raise IamAuthError("当前为 jwt 模式：请由 S2-IAM 校验令牌后注入身份，不接受调试头")
    user_id = (headers.get("x-debug-user") or "").strip()
    org_id = (headers.get("x-debug-org") or "").strip()
    raw_roles = (headers.get("x-debug-roles") or "").strip()
    if not user_id or not org_id:
        raise IamAuthError("缺少 X-Debug-User / X-Debug-Org 身份头")
    roles = frozenset(r.strip() for r in raw_roles.split(",") if r.strip())
    if not roles:
        raise IamAuthError("缺少 X-Debug-Roles 角色头")
    return Principal(user_id=user_id, org_id=org_id, roles=roles, data_scope=_scope_for(roles))

