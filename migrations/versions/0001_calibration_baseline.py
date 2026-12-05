"""校准链路基线：core / calib / iam 三个 schema、业务表、抽取视图与受控抽取函数。

Revision ID: 0001_baseline
Revises:
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def _schemas() -> None:
    for schema in ("core", "calib", "iam"):
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {schema}")


def upgrade() -> None:
    _schemas()

    op.create_table(
        "contacts",
        sa.Column("contact_id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("site_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.Text(), nullable=True),
        sa.Column("uscc", sa.String(32), nullable=True),
        sa.Column("mobile_enc", sa.LargeBinary(), nullable=True),
        sa.Column("mobile_hash", sa.String(64), nullable=True),
        sa.Column("name_hash", sa.String(64), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("industry_code", sa.String(16), nullable=True),
        sa.Column("region_code", sa.String(16), nullable=True),
        sa.Column("match_score", sa.Numeric(5, 2), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        schema="core",
    )
    op.create_index("ix_core_contacts_org_id", "contacts", ["org_id"], schema="core")
    op.create_index("ix_core_contacts_name_hash", "contacts", ["name_hash"], schema="core")

    op.create_table(
        "calibration_runs",
        sa.Column("run_id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("period_start", sa.Date(), nullable=False),
        sa.Column("period_end", sa.Date(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("requested_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        schema="calib",
    )
    op.create_index("ix_calib_runs_org_id", "calibration_runs", ["org_id"], schema="calib")

    op.create_table(
        "calibration_versions",
        sa.Column("version_id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("approved_by", sa.String(64), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["calib.calibration_runs.run_id"], ondelete="CASCADE"),
        sa.UniqueConstraint("run_id", "version_no", name="uq_calib_version_no"),
        schema="calib",
    )

    op.create_table(
        "calibration_artifacts",
        sa.Column("artifact_id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("bucket", sa.String(255), nullable=False),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("content_type", sa.String(128), nullable=False),
        sa.Column("bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False, server_default="180"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["calib.calibration_runs.run_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["version_id"], ["calib.calibration_versions.version_id"], ondelete="SET NULL"),
        schema="calib",
    )

    op.create_table(
        "permissions",
        sa.Column("code", sa.String(80), primary_key=True),
        sa.Column("module", sa.String(40), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        schema="iam",
    )

    op.create_table(
        "role_permissions",
        sa.Column("role_code", sa.String(40), primary_key=True),
        sa.Column("permission_code", sa.String(80), primary_key=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        schema="iam",
    )

    # 抽取视图：security_invoker = true 让权限按调用者校验（PostgreSQL 15+），
    # 视图本身只暴露白名单列，避免视图变成绕过列级授权的后门。
    op.execute(
        """
        CREATE OR REPLACE VIEW calib.v_contact_extract
        WITH (security_invoker = true) AS
        SELECT contact_id, org_id, site_id, industry_code, region_code, match_score, updated_at
        FROM core.contacts
        WHERE deleted_at IS NULL
        """
    )

    # 受控抽取函数：SECURITY INVOKER + 固定 search_path + 返回列白名单 + 分页上限。
    # 不用属主身份执行（DEFINER）：函数只返回调用者本就有列级 SELECT 的字段，按调用者身份校验即可；
    # DEFINER 会让「谁能执行谁就能读到属主全部权限」，是列级最小化的反向操作。
    op.execute(
        """
        CREATE OR REPLACE FUNCTION calib.extract_contacts(p_org_id uuid, p_limit integer DEFAULT 500)
        RETURNS TABLE (
            contact_id uuid, org_id uuid, site_id uuid,
            industry_code text, region_code text, match_score numeric, updated_at timestamptz
        )
        LANGUAGE sql
        STABLE
        SECURITY INVOKER
        SET search_path = pg_catalog, core
        AS $fn$
            SELECT c.contact_id, c.org_id, c.site_id, c.industry_code, c.region_code, c.match_score, c.updated_at
            FROM core.contacts c
            WHERE c.org_id = p_org_id AND c.deleted_at IS NULL
            ORDER BY c.updated_at DESC
            LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 5000)
        $fn$
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS calib.extract_contacts(uuid, integer)")
    op.execute("DROP VIEW IF EXISTS calib.v_contact_extract")
    op.drop_table("role_permissions", schema="iam")
    op.drop_table("permissions", schema="iam")
    op.drop_table("calibration_artifacts", schema="calib")
    op.drop_table("calibration_versions", schema="calib")
    op.drop_table("calibration_runs", schema="calib")
    op.drop_table("contacts", schema="core")
