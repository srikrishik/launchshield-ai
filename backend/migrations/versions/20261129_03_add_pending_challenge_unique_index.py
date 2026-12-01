"""Add pending challenge target-method unique index.

Revision ID: 20261129_03
Revises: 20261129_02
Create Date: 2026-11-30
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261129_03"
down_revision: Union[str, None] = "20261129_02"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_DUPLICATE_PENDING_CHALLENGES = sa.text(
    """
    SELECT target_id, method, COUNT(*) AS pending_count
    FROM verification_challenges
    WHERE status = 'pending'
    GROUP BY target_id, method
    HAVING COUNT(*) > 1
    ORDER BY target_id, method
    """
)


def upgrade() -> None:
    bind = op.get_bind()

    bind.execute(sa.text("LOCK TABLE verification_challenges IN SHARE MODE"))

    duplicates = bind.execute(_DUPLICATE_PENDING_CHALLENGES).fetchall()
    if duplicates:
        diagnostic = "; ".join(
            f"target_id={row.target_id}, method={row.method}, count={row.pending_count}"
            for row in duplicates
        )
        raise RuntimeError(
            "Cannot create ux_verification_challenges_pending_target_method: "
            f"duplicate pending verification challenges exist ({diagnostic}). "
            "Existing challenge records were not modified."
        )

    op.create_index(
        "ux_verification_challenges_pending_target_method",
        "verification_challenges",
        ["target_id", "method"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )


def downgrade() -> None:
    op.drop_index(
        "ux_verification_challenges_pending_target_method",
        table_name="verification_challenges",
    )
