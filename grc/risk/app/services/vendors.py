"""Vendors, their SLAs and measured downtime (M12-02)."""
from io import BytesIO
from uuid import UUID

from pypdf import PdfReader
from pypdf.errors import PyPdfError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from grc.risk.app.db.models import SlaMeasurement, Vendor, VendorSla, utc_now
from grc.risk.app.domain import sla
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.schemas.resilience import (MeasurementCreate, MeasurementRead, SlaCreate,
                                             SlaRead, VendorCreate, VendorRead)
from grc.risk.app.services import continuity, history
from shared.services.errors import ApiError

MAX_BYTES, MAX_PAGES = 2_000_000, 100


def create(session: Session, data: VendorCreate, role: str, request_id: str) -> Vendor:
    values = {**data.model_dump(), "asset_ids": continuity.check_assets(data.asset_ids)}
    return history.save(session, Vendor(**values, role=role), "vendor.create",
                        lambda row: row.vendor_id, role, request_id)


def retire(session: Session, vendor_id: UUID, role: str, request_id: str) -> Vendor:
    return history.retire(session, Vendor, Vendor.vendor_id, vendor_id, "vendor.retire", role,
                          request_id)


def get(session: Session, vendor_id: UUID, active: bool = False) -> Vendor:
    row = session.get(Vendor, vendor_id)
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Unknown vendor_id")
    if active and row.retired_at:
        raise ApiError(409, "ALREADY_RETIRED", "This vendor is retired")
    return row


def add_sla(session: Session, vendor_id: UUID, data: SlaCreate, role: str, request_id: str):
    get(session, vendor_id, active=True)
    row = VendorSla(vendor_id=vendor_id, source_name=data.source_name, role=role,
                    text=data.text.replace("\x00", ""), terms=data.terms.model_dump(mode="json"))
    return history.save(session, row, "vendor.sla", lambda _: vendor_id, role, request_id)


def read_file(name: str, content: bytes) -> str:
    """Text of an uploaded .txt or .pdf file. The file itself is not kept."""
    if len(content) > MAX_BYTES:
        raise ApiError(422, "FILE_TOO_LARGE", f"At most {MAX_BYTES // 1_000_000} MB")
    try:
        if content.startswith(b"%PDF-"):
            reader = PdfReader(BytesIO(content))
            if len(reader.pages) > MAX_PAGES:
                raise ApiError(422, "FILE_TOO_LARGE", f"At most {MAX_PAGES} pages")
            text = "\n".join(page.extract_text() for page in reader.pages)
        elif name.lower().endswith(".txt"):
            text = content.decode("utf-8-sig")
        else:
            raise ApiError(422, "UNSUPPORTED_FILE", "Upload a .txt or .pdf file")
    except (PyPdfError, UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError,
            RecursionError, NotImplementedError):
        raise ApiError(422, "UNREADABLE_FILE", "The file cannot be read") from None
    if len(text.strip()) < 20:
        raise ApiError(422, "NO_TEXT", "The file has no readable text. A scan is only a picture")
    return text


def add_measurement(session: Session, vendor_id: UUID, data: MeasurementCreate, role: str,
                    request_id: str) -> SlaMeasurement:
    get(session, vendor_id, active=True)
    if data.period_end < data.period_start:
        raise ApiError(422, "WRONG_PERIOD", "The period ends before it starts")
    if data.period_end > utc_now().date():
        raise ApiError(422, "DATE_IN_THE_FUTURE", "The period is not over yet")
    if data.downtime_minutes > ((data.period_end - data.period_start).days + 1) * 24 * 60:
        raise ApiError(422, "WRONG_DOWNTIME", "More downtime than the period has minutes")
    newest = _newest_sla(session, vendor_id)
    percent = sla.Terms.model_validate(newest.terms).uptime_percent if newest else None
    result = sla.measure(percent, data.period_start, data.period_end, data.downtime_minutes)
    row = SlaMeasurement(vendor_id=vendor_id, **data.model_dump(), role=role,
                         result=result.model_dump())
    try:
        return history.save(session, row, "vendor.measure", lambda _: vendor_id, role, request_id)
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "CONFLICT", "This period is already recorded") from None


def _newest_sla(session: Session, vendor_id: UUID) -> VendorSla | None:
    return session.scalars(select(VendorSla).where(VendorSla.vendor_id == vendor_id)
                           .order_by(VendorSla.id.desc()).limit(1)).first()


def view(session: Session, row: Vendor, times=None) -> VendorRead:
    """Gaps are calculated now, so a changed BIA or an expired contract shows at once."""
    newest, found = _newest_sla(session, row.vendor_id), None
    if newest:
        times = times or continuity.times_now(session)
        personal = set(sla.RULES["personal_data_standards"])
        assets = {}
        for asset in load_assets().values():
            if str(asset.asset_id) in row.asset_ids:
                standards = {getattr(s, "value", s) for s in asset.applicable_standards}
                assets[asset.hostname] = times[asset.asset_id], bool(standards & personal)
        terms = sla.Terms.model_validate(newest.terms)
        found = SlaRead(id=newest.id, source_name=newest.source_name, terms=terms,
                        gaps=sla.check_terms(terms, assets, utc_now().date()),
                        scan=sla.scan(newest.text), role=newest.role,
                        created_at=newest.created_at)
    measured = [MeasurementRead.model_validate(m) for m in session.scalars(
        select(SlaMeasurement).where(SlaMeasurement.vendor_id == row.vendor_id)
        .order_by(SlaMeasurement.period_start.desc(), SlaMeasurement.id.desc()).limit(24))]
    bad = found and (found.gaps or {"flagged", "missing"} & set(found.scan.topics.values())
                     or any(m.result.met is False for m in measured))
    return VendorRead(
        **{name: getattr(row, name) for name in ("vendor_id", "name", "service", "contact",
                                                 "asset_ids", "role", "created_at")},
        retired=row.retired_at is not None, sla=found, measurements=measured,
        status="NO_SLA" if not found else "GAPS" if bad else "OK")


def list_vendors(session: Session) -> list[VendorRead]:
    times = continuity.times_now(session)
    return [view(session, row, times) for row in session.scalars(
        select(Vendor).where(Vendor.retired_at.is_(None)).order_by(Vendor.name,
                                                                   Vendor.vendor_id))]
