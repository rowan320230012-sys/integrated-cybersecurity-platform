"""Incidents, their links to risks, and residual risk (M10-04)."""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Empty for assessments made before this version: residual risk was not calculated then.
    op.add_column("risk_assessments", sa.Column("residual_level", sa.String(50), nullable=True))
    op.create_table(
        "incidents",
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("mitre_attack_id", sa.String(20), nullable=False),
        sa.Column("containment_status", sa.String(50), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("incident_id", name="pk_incidents"),
    )
    op.create_index("ix_incidents_asset_id", "incidents", ["asset_id"])
    op.create_table(
        "risk_incidents",
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("risk_id", "incident_id", name="pk_risk_incidents"),
        sa.ForeignKeyConstraint(["risk_id"], ["risks.risk_id"], name="fk_risk_incidents_risk_id"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.incident_id"],
                                name="fk_risk_incidents_incident_id"),
    )


def downgrade() -> None:
    op.drop_table("risk_incidents")
    op.drop_table("incidents")
    op.drop_column("risk_assessments", "residual_level")
