"""Verified findings and their links to risks (M10-03)."""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("risks", sa.Column("stride", sa.String(50), nullable=True))
    op.create_table(
        "findings",
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("stride", sa.String(50), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("finding_id", name="pk_findings"),
    )
    op.create_index("ix_findings_asset_id", "findings", ["asset_id"])
    op.create_table(
        "risk_findings",
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("risk_id", "finding_id", name="pk_risk_findings"),
        sa.ForeignKeyConstraint(["risk_id"], ["risks.risk_id"], name="fk_risk_findings_risk_id"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.finding_id"],
                                name="fk_risk_findings_finding_id"),
    )


def downgrade() -> None:
    op.drop_table("risk_findings")
    op.drop_table("findings")
    op.drop_column("risks", "stride")
