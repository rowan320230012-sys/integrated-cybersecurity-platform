"""Safeguards and optimizer runs (M11-02). The database also enforces cost <= budget."""
import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "safeguards",
        sa.Column("safeguard_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(50), nullable=False),
        sa.Column("strategy", sa.String(50), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("cost", sa.Integer(), nullable=False),
        sa.Column("effects", sa.JSON(), nullable=False),
        sa.Column("basis", sa.Text(), nullable=False),
        sa.Column("requires", sa.JSON(), nullable=False),
        sa.Column("excludes", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("safeguard_id", name="pk_safeguards"),
        sa.CheckConstraint("strategy IN ('mitigate', 'transfer', 'avoid') AND cost >= 0",
                           name=op.f("ck_safeguards_strategy_and_cost")),
    )
    op.create_table(
        "optimizations",
        sa.Column("optimization_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(50), nullable=False),
        sa.Column("budget", sa.Integer(), nullable=False),
        sa.Column("total_cost", sa.Integer(), nullable=False),
        sa.Column("total_reduction", sa.Integer(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("optimization_id", name="pk_optimizations"),
        sa.CheckConstraint("total_cost >= 0 AND total_cost <= budget AND total_reduction >= 0",
                           name=op.f("ck_optimizations_within_budget")),
    )


def downgrade() -> None:
    op.drop_table("optimizations")
    op.drop_table("safeguards")
