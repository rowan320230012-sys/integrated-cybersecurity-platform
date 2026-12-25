"""Business impact analysis (M12-01). The database also enforces RTO + WRT <= MTD."""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "bia_assessments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("mtd_minutes", sa.Integer(), nullable=False),
        sa.Column("rto_minutes", sa.Integer(), nullable=False),
        sa.Column("wrt_minutes", sa.Integer(), nullable=False),
        sa.Column("rpo_minutes", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_bia_assessments"),
        sa.CheckConstraint("rto_minutes + wrt_minutes <= mtd_minutes",
                           name=op.f("ck_bia_assessments_recovery_within_mtd")),
        sa.CheckConstraint(
            "mtd_minutes > 0 AND rto_minutes > 0 AND wrt_minutes >= 0 AND rpo_minutes >= 0",
            name=op.f("ck_bia_assessments_valid_minutes")),
    )
    op.create_index("ix_bia_assessments_asset_id", "bia_assessments", ["asset_id"])


def downgrade() -> None:
    op.drop_table("bia_assessments")
