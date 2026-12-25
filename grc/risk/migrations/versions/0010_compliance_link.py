"""Copies of the compliance part's file, and links between risks and its controls."""
import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "compliance_exports",
        sa.Column("export_id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(50), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.PrimaryKeyConstraint("export_id", name="pk_compliance_exports"),
    )
    op.create_table(
        "risk_controls",
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("control_id", sa.String(30), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["risk_id"], ["risks.risk_id"], name="fk_risk_controls_risk_id"),
        sa.PrimaryKeyConstraint("risk_id", "control_id", name="pk_risk_controls"),
    )


def downgrade() -> None:
    op.drop_table("risk_controls")
    op.drop_table("compliance_exports")
