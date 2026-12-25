"""Recovery plans, vendor SLAs, breach clocks, CSIRT and after-action reviews (M12)."""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "business_services",
        sa.Column("service_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("owner", sa.String(200), nullable=False),
        sa.Column("criticality_tier", sa.Integer(), nullable=False),
        sa.Column("mtd_minutes", sa.Integer(), nullable=False),
        sa.Column("asset_ids", sa.JSON(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "criticality_tier BETWEEN 1 AND 4 AND mtd_minutes > 0",
            name=op.f("ck_business_services_tier_and_mtd")),
        sa.PrimaryKeyConstraint("service_id", name="pk_business_services")
    )
    op.create_table(
        "csirt_assignments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("csirt_role", sa.String(50), nullable=False),
        sa.Column("person", sa.String(200), nullable=False),
        sa.Column("contact", sa.String(200), nullable=False),
        sa.Column("backup", sa.String(200), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_csirt_assignments")
    )
    op.create_index("ix_csirt_assignments_csirt_role", "csirt_assignments", ["csirt_role"])
    op.create_table(
        "recovery_plans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("plan", sa.JSON(), nullable=False),
        sa.Column("status_then", sa.String(50), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_recovery_plans")
    )
    op.create_index("ix_recovery_plans_asset_id", "recovery_plans", ["asset_id"])
    op.create_table(
        "site_reviews",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("budget", sa.Integer(), nullable=False),
        sa.Column("times", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "budget >= 0",
            name=op.f("ck_site_reviews_budget")),
        sa.PrimaryKeyConstraint("id", name="pk_site_reviews")
    )
    op.create_index("ix_site_reviews_asset_id", "site_reviews", ["asset_id"])
    op.create_table(
        "vendors",
        sa.Column("vendor_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("service", sa.String(200), nullable=False),
        sa.Column("contact", sa.String(200), nullable=False),
        sa.Column("asset_ids", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("vendor_id", name="pk_vendors")
    )
    op.create_table(
        "after_action_reviews",
        sa.Column("aar_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(50), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signer_name", sa.String(200), nullable=True),
        sa.Column("sign_rationale", sa.Text(), nullable=True),
        sa.Column("signed_role", sa.String(50), nullable=True),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("seal", sa.String(64), nullable=True),
        sa.CheckConstraint(
            "(status = 'DRAFT' AND signer_name IS NULL AND sign_rationale IS NULL "
            "AND signed_role IS NULL AND signed_at IS NULL AND seal IS NULL) "
            "OR (status = 'SIGNED' AND signer_name IS NOT NULL "
            "AND length(trim(signer_name)) > 0 AND sign_rationale IS NOT NULL "
            "AND length(trim(sign_rationale)) > 0 AND signed_role IS NOT NULL "
            "AND signed_role = 'ciso' AND signed_at IS NOT NULL AND seal IS NOT NULL "
            "AND length(seal) = 64)",
            name=op.f("ck_after_action_reviews_ciso_signature")),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.incident_id"],
                                name="fk_after_action_reviews_incident_id"),
        sa.PrimaryKeyConstraint("aar_id", name="pk_after_action_reviews"),
        sa.UniqueConstraint("incident_id", "version", name="uq_after_action_reviews_incident_id")
    )
    op.create_table(
        "breach_cases",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("aware_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.incident_id"],
                                name="fk_breach_cases_incident_id"),
        sa.PrimaryKeyConstraint("case_id", name="pk_breach_cases")
    )
    op.create_index("ix_breach_cases_asset_id", "breach_cases", ["asset_id"])
    op.create_index("ix_breach_cases_incident_id", "breach_cases", ["incident_id"])
    op.create_table(
        "sla_measurements",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vendor_id", sa.Uuid(), nullable=False),
        sa.Column("period_start", sa.Date(), nullable=False),
        sa.Column("period_end", sa.Date(), nullable=False),
        sa.Column("downtime_minutes", sa.Integer(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "downtime_minutes >= 0 AND period_end >= period_start",
            name=op.f("ck_sla_measurements_period")),
        sa.ForeignKeyConstraint(["vendor_id"], ["vendors.vendor_id"],
                                name="fk_sla_measurements_vendor_id"),
        sa.PrimaryKeyConstraint("id", name="pk_sla_measurements"),
        sa.UniqueConstraint("vendor_id", "period_start", "period_end",
                            name="uq_sla_measurements_vendor_id")
    )
    op.create_table(
        "vendor_slas",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vendor_id", sa.Uuid(), nullable=False),
        sa.Column("source_name", sa.String(200), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("terms", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["vendor_id"], ["vendors.vendor_id"],
                                name="fk_vendor_slas_vendor_id"),
        sa.PrimaryKeyConstraint("id", name="pk_vendor_slas")
    )
    op.create_index("ix_vendor_slas_vendor_id", "vendor_slas", ["vendor_id"])
    op.create_table(
        "breach_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("duty", sa.String(100), nullable=True),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("role", sa.String(50), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "kind IN ('assessed', 'notified', 'closed') "
            "AND ((kind = 'notified') = (duty IS NOT NULL))",
            name=op.f("ck_breach_events_kind")),
        sa.ForeignKeyConstraint(["case_id"], ["breach_cases.case_id"],
                                name="fk_breach_events_case_id"),
        sa.PrimaryKeyConstraint("id", name="pk_breach_events"),
        sa.UniqueConstraint("case_id", "duty", name="uq_breach_events_case_id")
    )


def downgrade() -> None:
    op.drop_table("breach_events")
    op.drop_table("vendor_slas")
    op.drop_table("sla_measurements")
    op.drop_table("breach_cases")
    op.drop_table("after_action_reviews")
    op.drop_table("vendors")
    op.drop_table("site_reviews")
    op.drop_table("recovery_plans")
    op.drop_table("csirt_assignments")
    op.drop_table("business_services")
