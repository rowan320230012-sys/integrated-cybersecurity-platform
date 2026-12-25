"""Retests of patched findings (M10-04)."""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "patch_checks",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("result", sa.String(50), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_patch_checks"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.finding_id"],
                                name="fk_patch_checks_finding_id"),
        sa.CheckConstraint("result IN ('verified', 'failed')",
                           name=op.f("ck_patch_checks_result")),
    )
    op.create_index("ix_patch_checks_finding_id", "patch_checks", ["finding_id"])


def downgrade() -> None:
    op.drop_table("patch_checks")
