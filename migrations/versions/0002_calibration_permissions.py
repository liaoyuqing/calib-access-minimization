"""权限点注册与默认角色矩阵（校准链路四个权限点）。

需求原文的默认授予：
  数据管理员：run.read / run.create / version.manage
  运营主管　：run.read / version.approve
  集团管理层：run.read
  系统管理员：无（这里显式删除历史授权，避免「管理员」被当成通配符）

Revision ID: 0002_calib_permissions
Revises: 0001_baseline
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_calib_permissions"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

# 冻结在迁移里的权限点定义：与 app/permissions.py 一一对应，由测试比对，避免只改一边。
PERMISSION_POINTS: tuple[tuple[str, str, str], ...] = (
    ("calibration.run.read", "calibration", "查看校准任务、版本与产物清单（不含联系方式等敏感列）"),
    ("calibration.run.create", "calibration", "新建校准任务并发起一次校准计算"),
    ("calibration.version.manage", "calibration", "创建/提交校准版本，登记校准产物"),
    ("calibration.version.approve", "calibration", "批准校准版本使其对下游生效（不能批准自己提交的版本）"),
)

DEFAULT_ROLE_GRANTS: tuple[tuple[str, str, str], ...] = (
    ("data_admin", "calibration.run.read", "默认授予：数据管理员可查看校准任务"),
    ("data_admin", "calibration.run.create", "默认授予：数据管理员可发起校准"),
    ("data_admin", "calibration.version.manage", "默认授予：数据管理员可提交版本与产物"),
    ("ops_manager", "calibration.run.read", "默认授予：运营主管可查看校准任务"),
    ("ops_manager", "calibration.version.approve", "默认授予：运营主管批准版本"),
    ("group_exec", "calibration.run.read", "默认授予：集团管理层只读"),
)


def upgrade() -> None:
    bind = op.get_bind()

    for code, module, description in PERMISSION_POINTS:
        bind.execute(
            sa.text(
                """
                INSERT INTO iam.permissions (code, module, description)
                VALUES (:code, :module, :description)
                ON CONFLICT (code) DO UPDATE
                   SET module = EXCLUDED.module, description = EXCLUDED.description
                """
            ),
            {"code": code, "module": module, "description": description},
        )

    for role_code, permission_code, note in DEFAULT_ROLE_GRANTS:
        bind.execute(
            sa.text(
                """
                INSERT INTO iam.role_permissions (role_code, permission_code, note)
                VALUES (:role_code, :permission_code, :note)
                ON CONFLICT (role_code, permission_code) DO UPDATE SET note = EXCLUDED.note
                """
            ),
            {"role_code": role_code, "permission_code": permission_code, "note": note},
        )

    # 系统管理员：显式收回校准链路的任何授权（含历史遗留），保证「无」不是靠没人给。
    bind.execute(
        sa.text(
            "DELETE FROM iam.role_permissions WHERE role_code = 'sys_admin' AND permission_code LIKE 'calibration.%'"
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DELETE FROM iam.role_permissions WHERE permission_code LIKE 'calibration.%'"))
    bind.execute(sa.text("DELETE FROM iam.permissions WHERE code LIKE 'calibration.%'"))

