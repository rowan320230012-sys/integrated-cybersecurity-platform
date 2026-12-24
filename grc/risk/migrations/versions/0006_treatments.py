"""Treatments and CISO approvals (M11-01, M11-03)."""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "treatments",
        sa.Column("treatment_id", sa.Uuid(), nullable=False),
        sa.Column("risk_id", sa.Uuid(), nullable=False),
        sa.Column("strategy", sa.String(50), nullable=False),
        sa.Column("plan", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(50), nullable=True),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("treatment_id", name="pk_treatments"),
        sa.ForeignKeyConstraint(["risk_id"], ["risks.risk_id"], name="fk_treatments_risk_id"),
        sa.CheckConstraint(
            "(strategy = 'accept' AND status IS NULL) OR "
            "(strategy IN ('mitigate', 'transfer', 'avoid') AND status IS NOT NULL AND "
            "status IN ('PLANNED', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED'))",
            name=op.f("ck_treatments_strategy_and_status")),
    )
    op.create_index("ix_treatments_risk_id", "treatments", ["risk_id"])
    op.create_table(
        "approvals",
        sa.Column("approval_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("treatment_id", sa.Uuid(), nullable=True),
        sa.Column("request", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(50), nullable=False),
        sa.Column("requested_role", sa.String(50), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approver_name", sa.String(200), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("decided_role", sa.String(50), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("levels", sa.JSON(), nullable=True),
        sa.Column("seal", sa.String(64), nullable=True),
        sa.PrimaryKeyConstraint("approval_id", name="pk_approvals"),
        sa.ForeignKeyConstraint(["treatment_id"], ["treatments.treatment_id"],
                                name="fk_approvals_treatment_id"),
        sa.UniqueConstraint("treatment_id", name="uq_approvals_treatment_id"),
        sa.CheckConstraint(
            "(kind = 'risk_acceptance' AND treatment_id IS NOT NULL) OR "
            "(kind = 'policy_exception' AND treatment_id IS NULL)",
            name=op.f("ck_approvals_kind")),
        # The lock: no decision without a CISO, a name, a reason, a time and a seal.
        sa.CheckConstraint(
            "(status = 'PENDING_CISO_APPROVAL' AND approver_name IS NULL AND rationale IS NULL "
            "AND decided_role IS NULL AND decided_at IS NULL AND seal IS NULL) OR "
            "(status IN ('APPROVED', 'REJECTED') AND approver_name IS NOT NULL "
            "AND length(trim(approver_name)) > 0 AND rationale IS NOT NULL "
            "AND length(trim(rationale)) > 0 AND decided_role IS NOT NULL "
            "AND decided_role = 'ciso' AND decided_at IS NOT NULL AND seal IS NOT NULL "
            "AND length(seal) = 64)",
            name=op.f("ck_approvals_ciso_lock")),
    )


def downgrade() -> None:
    op.drop_table("approvals")
    op.drop_table("treatments")
