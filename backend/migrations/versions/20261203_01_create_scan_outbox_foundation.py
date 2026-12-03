"""Create authorization safeguards, scans, and outbox events.

Revision ID: 20261203_01
Revises: 20261129_03
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.types import Uuid

revision: str = "20261203_01"
down_revision: Union[str, None] = "20261129_03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_INCONSISTENT_AUTHORIZATIONS = sa.text(
    """
    SELECT COUNT(*)
    FROM target_authorizations AS ta
    JOIN project_targets AS target ON target.id = ta.target_id
    JOIN projects AS project ON project.id = target.project_id
    WHERE ta.user_id <> project.owner_id
    """
)
_UNVERIFIED_AUTHORIZATIONS = sa.text(
    """
    SELECT COUNT(*)
    FROM target_authorizations AS ta
    LEFT JOIN verification_challenges AS challenge
      ON challenge.id = ta.verified_challenge_id
     AND challenge.target_id = ta.target_id
    WHERE challenge.id IS NULL
       OR challenge.status <> 'verified'
       OR challenge.verified_at IS NULL
    """
)
_LEGACY_ACTIVE_AUTHORIZATIONS = sa.text(
    "SELECT COUNT(*) FROM target_authorizations WHERE status = 'active'"
)


def _count(bind, statement: sa.TextClause) -> int:
    return int(bind.execute(statement).scalar_one())


def _preflight_authorizations(bind) -> None:
    bind.execute(
        sa.text(
            "LOCK TABLE projects, project_targets, verification_challenges, "
            "target_authorizations IN SHARE ROW EXCLUSIVE MODE"
        )
    )

    inconsistent_count = _count(bind, _INCONSISTENT_AUTHORIZATIONS)
    unverified_count = _count(bind, _UNVERIFIED_AUTHORIZATIONS)
    active_count = _count(bind, _LEGACY_ACTIVE_AUTHORIZATIONS)

    problems = []
    if inconsistent_count:
        problems.append(f"inconsistent project/target/user rows={inconsistent_count}")
    if unverified_count:
        problems.append(f"authorizations with unverified challenges={unverified_count}")
    if active_count:
        problems.append(f"legacy active authorizations without consent={active_count}")
    if problems:
        raise RuntimeError(
            "Cannot create scan/outbox foundation; migration preflight failed: "
            + "; ".join(problems)
            + ". Existing authorization data was not modified."
        )


def _create_authorization_triggers() -> None:
    op.execute(
        """
        CREATE FUNCTION enforce_authorization_challenge_verified()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            challenge_status text;
            challenge_verified_at timestamptz;
        BEGIN
            SELECT status, verified_at
              INTO challenge_status, challenge_verified_at
              FROM verification_challenges
             WHERE id = NEW.verified_challenge_id
               AND target_id = NEW.target_id
             FOR UPDATE;

            IF NOT FOUND
               OR challenge_status <> 'verified'
               OR challenge_verified_at IS NULL THEN
                RAISE EXCEPTION
                    'authorization requires a verified challenge for the same target';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_authorization_requires_verified_challenge
        BEFORE INSERT OR UPDATE OF target_id, verified_challenge_id
        ON target_authorizations
        FOR EACH ROW
        EXECUTE FUNCTION enforce_authorization_challenge_verified();
        """
    )
    op.execute(
        """
        CREATE FUNCTION prevent_referenced_challenge_downgrade()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF OLD.status = 'verified'
               AND (NEW.status <> 'verified' OR NEW.verified_at IS NULL)
               AND EXISTS (
                   SELECT 1
                     FROM target_authorizations AS ta
                    WHERE ta.target_id = OLD.target_id
                      AND ta.verified_challenge_id = OLD.id
               ) THEN
                RAISE EXCEPTION
                    'a challenge referenced by an authorization cannot be downgraded';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_prevent_referenced_challenge_downgrade
        BEFORE UPDATE OF status, verified_at
        ON verification_challenges
        FOR EACH ROW
        EXECUTE FUNCTION prevent_referenced_challenge_downgrade();
        """
    )
    op.execute(
        """
        CREATE FUNCTION enforce_authorization_maximum_duration()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF NEW.declaration_accepted
               AND NEW.expires_at > NEW.accepted_at + INTERVAL '30 days' THEN
                RAISE EXCEPTION
                    'affirmatively accepted authorization cannot exceed 30 days';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_authorization_maximum_duration
        BEFORE INSERT OR UPDATE OF declaration_accepted, accepted_at, expires_at
        ON target_authorizations
        FOR EACH ROW
        EXECUTE FUNCTION enforce_authorization_maximum_duration();
        """
    )


def _drop_authorization_triggers() -> None:
    op.execute(
        "DROP TRIGGER trg_authorization_maximum_duration ON target_authorizations"
    )
    op.execute(
        "DROP FUNCTION enforce_authorization_maximum_duration()"
    )
    op.execute(
        "DROP TRIGGER trg_prevent_referenced_challenge_downgrade "
        "ON verification_challenges"
    )
    op.execute("DROP FUNCTION prevent_referenced_challenge_downgrade()")
    op.execute(
        "DROP TRIGGER trg_authorization_requires_verified_challenge "
        "ON target_authorizations"
    )
    op.execute("DROP FUNCTION enforce_authorization_challenge_verified()")


def upgrade() -> None:
    bind = op.get_bind()
    _preflight_authorizations(bind)

    op.create_unique_constraint(
        "uq_projects_id_owner_id",
        "projects",
        ["id", "owner_id"],
    )
    op.create_unique_constraint(
        "uq_project_targets_project_id_id",
        "project_targets",
        ["project_id", "id"],
    )
    op.add_column(
        "target_authorizations",
        sa.Column("project_id", Uuid(as_uuid=True), nullable=True),
    )
    op.add_column(
        "target_authorizations",
        sa.Column("declaration_accepted", sa.Boolean(), nullable=True),
    )
    op.execute(
        """
        UPDATE target_authorizations AS ta
           SET project_id = target.project_id,
               declaration_accepted = FALSE
          FROM project_targets AS target
         WHERE target.id = ta.target_id
        """
    )
    op.alter_column("target_authorizations", "project_id", nullable=False)
    op.alter_column("target_authorizations", "declaration_accepted", nullable=False)
    op.drop_constraint(
        "fk_target_authorizations_target_id",
        "target_authorizations",
        type_="foreignkey",
    )
    op.create_unique_constraint(
        "uq_target_authorizations_project_target_id",
        "target_authorizations",
        ["project_id", "target_id", "id"],
    )
    op.create_foreign_key(
        "fk_target_authorizations_project_target",
        "target_authorizations",
        "project_targets",
        ["project_id", "target_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_target_authorizations_project_owner",
        "target_authorizations",
        "projects",
        ["project_id", "user_id"],
        ["id", "owner_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_target_authorizations_active_consent",
        "target_authorizations",
        "status <> 'active' OR declaration_accepted",
    )
    _create_authorization_triggers()

    op.create_table(
        "scans",
        sa.Column("id", Uuid(as_uuid=True), nullable=False),
        sa.Column("project_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("target_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("authorization_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "status",
            sa.String(),
            server_default=sa.text("'queued'"),
            nullable=False,
        ),
        sa.Column(
            "options",
            sa.JSON(),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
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
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "execution_generation",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id"],
            ["project_targets.project_id", "project_targets.id"],
            ondelete="RESTRICT",
            name="fk_scans_project_target",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "target_id", "authorization_id"],
            [
                "target_authorizations.project_id",
                "target_authorizations.target_id",
                "target_authorizations.id",
            ],
            ondelete="RESTRICT",
            name="fk_scans_authorization_target",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "requested_by_user_id"],
            ["projects.id", "projects.owner_id"],
            ondelete="RESTRICT",
            name="fk_scans_project_requester",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            ondelete="RESTRICT",
            name="fk_scans_requested_by_user_id",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_scans"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', "
            "'partially_completed', 'failed', 'cancelled')",
            name="ck_scans_status",
        ),
        sa.CheckConstraint(
            "attempt_count BETWEEN 0 AND 3",
            name="ck_scans_attempt_count",
        ),
        sa.CheckConstraint(
            "execution_generation >= 1",
            name="ck_scans_execution_generation",
        ),
        sa.CheckConstraint(
            "length(failure_code) <= 64",
            name="ck_scans_failure_code_length",
        ),
        sa.CheckConstraint(
            "(status = 'running' AND attempt_count BETWEEN 1 AND 3 "
            "AND lease_expires_at IS NOT NULL) OR "
            "(status <> 'running' AND lease_expires_at IS NULL)",
            name="ck_scans_running_lease",
        ),
        sa.CheckConstraint(
            "(status IN ('completed', 'partially_completed', 'failed', 'cancelled') "
            "AND completed_at IS NOT NULL) OR "
            "(status IN ('queued', 'running') AND completed_at IS NULL)",
            name="ck_scans_completed_at",
        ),
        sa.CheckConstraint(
            "(status = 'running' AND started_at IS NOT NULL) OR "
            "(status = 'queued' AND started_at IS NULL) OR "
            "status IN ('completed', 'partially_completed', 'failed', 'cancelled')",
            name="ck_scans_started_at",
        ),
        sa.CheckConstraint(
            "started_at IS NULL OR started_at >= created_at",
            name="ck_scans_started_at_after_created_at",
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="ck_scans_completed_at_after_created_at",
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="ck_scans_completed_at_after_started_at",
        ),
        sa.CheckConstraint(
            "status <> 'queued' OR attempt_count < 3",
            name="ck_scans_queued_attempt_count",
        ),
    )
    op.create_index(
        "ix_scans_project_created_at",
        "scans",
        ["project_id", "created_at", "id"],
    )
    op.create_index(
        "ix_scans_target_created_at",
        "scans",
        ["target_id", "created_at", "id"],
    )
    op.create_index(
        "ix_scans_queued_next_attempt",
        "scans",
        ["next_attempt_at", "created_at", "id"],
        postgresql_where=sa.text("status = 'queued'"),
    )
    op.create_index(
        "ix_scans_running_lease_expires_at",
        "scans",
        ["lease_expires_at"],
        postgresql_where=sa.text("status = 'running'"),
    )

    op.create_table(
        "outbox_events",
        sa.Column("id", Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "event_type",
            sa.String(),
            server_default=sa.text("'scan.execute'"),
            nullable=False,
        ),
        sa.Column("scan_id", Uuid(as_uuid=True), nullable=False),
        sa.Column("execution_generation", sa.Integer(), nullable=False),
        sa.Column(
            "payload",
            sa.JSON(),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("lease_token", sa.String(length=64), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            ondelete="RESTRICT",
            name="fk_outbox_events_scan_id",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_outbox_events"),
        sa.UniqueConstraint(
            "scan_id",
            "execution_generation",
            "event_type",
            name="uq_outbox_scan_generation_event_type",
        ),
        sa.CheckConstraint(
            "event_type = 'scan.execute'",
            name="ck_outbox_event_type",
        ),
        sa.CheckConstraint(
            "execution_generation >= 1",
            name="ck_outbox_execution_generation",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_outbox_attempt_count",
        ),
        sa.CheckConstraint(
            "(lease_token IS NULL AND lease_expires_at IS NULL) OR "
            "(lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)",
            name="ck_outbox_lease_pair",
        ),
        sa.CheckConstraint(
            "published_at IS NULL OR "
            "(lease_token IS NULL AND lease_expires_at IS NULL)",
            name="ck_outbox_published_without_lease",
        ),
    )
    op.create_index(
        "ix_outbox_events_due",
        "outbox_events",
        ["available_at", "created_at", "id"],
        postgresql_where=sa.text("published_at IS NULL"),
    )
    op.create_index(
        "ix_outbox_events_expired_lease",
        "outbox_events",
        ["lease_expires_at"],
        postgresql_where=sa.text(
            "published_at IS NULL AND lease_expires_at IS NOT NULL"
        ),
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text(
            "LOCK TABLE outbox_events, scans, target_authorizations "
            "IN ACCESS EXCLUSIVE MODE"
        )
    )
    scan_count = int(bind.execute(sa.text("SELECT COUNT(*) FROM scans")).scalar_one())
    outbox_count = int(
        bind.execute(sa.text("SELECT COUNT(*) FROM outbox_events")).scalar_one()
    )
    consent_count = int(
        bind.execute(
            sa.text(
                "SELECT COUNT(*) FROM target_authorizations "
                "WHERE declaration_accepted = TRUE"
            )
        ).scalar_one()
    )
    if scan_count or outbox_count or consent_count:
        raise RuntimeError(
            "Cannot downgrade scan/outbox foundation without losing durable data: "
            f"scans={scan_count}, outbox_events={outbox_count}, "
            f"accepted_consent_authorizations={consent_count}. "
            "No tables or records were dropped."
        )

    op.drop_index("ix_outbox_events_expired_lease", table_name="outbox_events")
    op.drop_index("ix_outbox_events_due", table_name="outbox_events")
    op.drop_table("outbox_events")
    op.drop_index("ix_scans_running_lease_expires_at", table_name="scans")
    op.drop_index("ix_scans_queued_next_attempt", table_name="scans")
    op.drop_index("ix_scans_target_created_at", table_name="scans")
    op.drop_index("ix_scans_project_created_at", table_name="scans")
    op.drop_table("scans")

    _drop_authorization_triggers()
    op.drop_constraint(
        "ck_target_authorizations_active_consent",
        "target_authorizations",
        type_="check",
    )
    op.drop_constraint(
        "fk_target_authorizations_project_owner",
        "target_authorizations",
        type_="foreignkey",
    )
    op.drop_constraint(
        "fk_target_authorizations_project_target",
        "target_authorizations",
        type_="foreignkey",
    )
    op.drop_constraint(
        "uq_target_authorizations_project_target_id",
        "target_authorizations",
        type_="unique",
    )
    op.create_foreign_key(
        "fk_target_authorizations_target_id",
        "target_authorizations",
        "project_targets",
        ["target_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.drop_column("target_authorizations", "declaration_accepted")
    op.drop_column("target_authorizations", "project_id")
    op.drop_constraint(
        "uq_project_targets_project_id_id",
        "project_targets",
        type_="unique",
    )
    op.drop_constraint("uq_projects_id_owner_id", "projects", type_="unique")
