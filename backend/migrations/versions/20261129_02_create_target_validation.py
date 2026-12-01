"""Create target validation and authorization tables.

Revision ID: 20261129_02
Revises: 20261129_01
Create Date: 2026-11-29
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.types import Uuid

revision: str = "20261129_02"
down_revision: Union[str, None] = "20261129_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "project_targets",
        sa.Column("id", Uuid(as_uuid=True), nullable=False),
        sa.Column("project_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("hostname", sa.String(length=253), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            ondelete="RESTRICT",
            name="fk_project_targets_project_id",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_project_targets"),
        sa.UniqueConstraint(
            "project_id",
            "hostname",
            name="uq_project_targets_project_id_hostname",
        ),
        sa.CheckConstraint(
            "hostname <> ''",
            name="ck_project_targets_hostname_not_empty",
        ),
        sa.CheckConstraint(
            "hostname = lower(hostname)",
            name="ck_project_targets_hostname_lowercase",
        ),
        sa.CheckConstraint(
            "length(hostname) <= 253",
            name="ck_project_targets_hostname_length",
        ),
    )
    op.create_index(
        "ix_project_targets_project_id",
        "project_targets",
        ["project_id"],
        unique=False,
    )

    op.create_table(
        "verification_challenges",
        sa.Column("id", Uuid(as_uuid=True), nullable=False),
        sa.Column("target_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("method", sa.String(), nullable=False),
        sa.Column("token_hash", sa.LargeBinary(length=32), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["project_targets.id"],
            ondelete="RESTRICT",
            name="fk_verification_challenges_target_id",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_verification_challenges"),
        sa.UniqueConstraint(
            "target_id",
            "id",
            name="uq_verification_challenges_target_id_id",
        ),
        sa.UniqueConstraint(
            "token_hash",
            name="uq_verification_challenges_token_hash",
        ),
        sa.CheckConstraint(
            "octet_length(token_hash) = 32",
            name="ck_verification_challenges_token_hash_length",
        ),
        sa.CheckConstraint(
            "method IN ('dns_txt', 'http')",
            name="ck_verification_challenges_method",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'verified', 'failed', 'expired', 'cancelled')",
            name="ck_verification_challenges_status",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 0 AND 5",
            name="ck_verification_challenges_attempt_count",
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="ck_verification_challenges_expires_at",
        ),
        sa.CheckConstraint(
            "(status = 'verified' AND verified_at IS NOT NULL) OR "
            "(status <> 'verified' AND verified_at IS NULL)",
            name="ck_verification_challenges_verified_at",
        ),
    )
    op.create_index(
        "ix_verification_challenges_target_status_created_at",
        "verification_challenges",
        ["target_id", "status", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_verification_challenges_target_expires_at",
        "verification_challenges",
        ["target_id", "expires_at"],
        unique=False,
    )

    op.create_table(
        "target_authorizations",
        sa.Column("id", Uuid(as_uuid=True), nullable=False),
        sa.Column("target_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("verified_challenge_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("hostname", sa.String(length=253), nullable=False),
        sa.Column(
            "declaration_version",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["project_targets.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_target_id",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_user_id",
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "verified_challenge_id"],
            ["verification_challenges.target_id", "verification_challenges.id"],
            ondelete="RESTRICT",
            name="fk_target_authorizations_challenge_target",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_target_authorizations"),
        sa.UniqueConstraint(
            "verified_challenge_id",
            name="uq_target_authorizations_verified_challenge_id",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'expired', 'revoked')",
            name="ck_target_authorizations_status",
        ),
        sa.CheckConstraint(
            "hostname <> '' AND hostname = lower(hostname)",
            name="ck_target_authorizations_hostname",
        ),
        sa.CheckConstraint(
            "declaration_version >= 1",
            name="ck_target_authorizations_declaration_version",
        ),
        sa.CheckConstraint(
            "expires_at > accepted_at",
            name="ck_target_authorizations_expires_at",
        ),
        sa.CheckConstraint(
            "(status = 'revoked' AND revoked_at IS NOT NULL) OR "
            "(status IN ('active', 'expired') AND revoked_at IS NULL)",
            name="ck_target_authorizations_revoked_at",
        ),
    )
    op.create_index(
        "uq_target_authorizations_active_target",
        "target_authorizations",
        ["target_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
        sqlite_where=sa.text("status = 'active'"),
    )
    op.create_index(
        "ix_target_authorizations_target_status_expires_at",
        "target_authorizations",
        ["target_id", "status", "expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_target_authorizations_user_status_expires_at",
        "target_authorizations",
        ["user_id", "status", "expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_target_authorizations_user_status_expires_at",
        table_name="target_authorizations",
    )
    op.drop_index(
        "ix_target_authorizations_target_status_expires_at",
        table_name="target_authorizations",
    )
    op.drop_index(
        "uq_target_authorizations_active_target",
        table_name="target_authorizations",
    )
    op.drop_table("target_authorizations")

    op.drop_index(
        "ix_verification_challenges_target_expires_at",
        table_name="verification_challenges",
    )
    op.drop_index(
        "ix_verification_challenges_target_status_created_at",
        table_name="verification_challenges",
    )
    op.drop_table("verification_challenges")

    op.drop_index("ix_project_targets_project_id", table_name="project_targets")
    op.drop_table("project_targets")
