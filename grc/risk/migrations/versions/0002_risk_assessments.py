"""Append-only history of risk assessments (M10-01)."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_assessments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(50), nullable=False),
        sa.Column("method_version", sa.String(50), nullable=False),
        sa.Column("inputs", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("inherent_level", sa.String(50), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_risk_assessments"),
        sa.ForeignKeyConstraint(["risk_id"], ["risks.risk_id"],
                                name="fk_risk_assessments_risk_id"),
    )
    op.create_index("ix_risk_assessments_risk_id", "risk_assessments", ["risk_id"])


def downgrade() -> None:
    op.drop_table("risk_assessments")
