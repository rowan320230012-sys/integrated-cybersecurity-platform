"""Verified patches lower residual risk (M10-04). Inherent risk never changes here.

M01's incident has no patch result yet (Q9), so a person records the retest of a finding.
"""
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from grc.risk.app.db.models import AuditLog, FindingRecord, PatchCheck, RiskFinding, utc_now
from grc.risk.app.schemas.finding import PatchCreate, PatchOutcome
from grc.risk.app.schemas.incident import ResidualChange
from grc.risk.app.services import assessments
from shared.services.errors import ApiError


def record(session: Session, finding_id: UUID, data: PatchCreate, role: str,
           request_id: str) -> PatchOutcome:
    finding = session.get(FindingRecord, finding_id)
    if finding is None:
        raise ApiError(404, "NOT_FOUND", "Unknown finding_id")
    if not finding.detected_at < data.checked_at <= utc_now():
        raise ApiError(422, "INVALID_CHECK_TIME",
                       "checked_at must be after the finding was detected and not in the future")
    assessments.lock_asset(session, finding.asset_id)
    session.add_all([
        PatchCheck(finding_id=finding_id, result=data.result, checked_at=data.checked_at,
                   evidence=data.evidence, role=role),
        AuditLog(role=role, action=f"finding.patch_{data.result}", entity_id=finding_id,
                 request_id=request_id)])
    session.flush()
    session.expire(finding, ["patch_checks"])
    changes = []
    for risk_id in session.scalars(select(RiskFinding.risk_id).order_by(RiskFinding.risk_id)
                                   .where(RiskFinding.finding_id == finding_id)).all():
        before, after = assessments.recalculate(
            session, risk_id, f"Automatic: recalculated after patch check of finding "
            f"{finding_id}, result {data.result}", role, request_id)
        changes.append(ResidualChange(
            risk_id=risk_id, inherent=after and after.inherent_level,
            residual_before=before and before.residual_level,
            residual_after=after and after.residual_level))
    status = finding.patch_status
    session.commit()
    return PatchOutcome(finding_id=finding_id, patch_status=status, changes=changes)
