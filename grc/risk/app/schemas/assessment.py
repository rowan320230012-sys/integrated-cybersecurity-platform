"""What a risk assessment accepts and returns."""
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from grc.risk.app.domain.methodologies import (cramm, ebios_rm, iso_27005, mehari, nist,
                                               octave_allegro)
from grc.risk.app.schemas.text import LongText


class _Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rationale: LongText  # why these levels were chosen


class NistAssessment(_Assessment):
    method: Literal["nist_sp_800_30"]
    inputs: nist.NistInputs


class IsoAssessment(_Assessment):
    method: Literal["iso_27005"]
    inputs: iso_27005.Inputs


class OctaveAssessment(_Assessment):
    method: Literal["octave_allegro"]
    inputs: octave_allegro.Inputs


class CrammAssessment(_Assessment):
    method: Literal["cramm"]
    inputs: cramm.Inputs


class MehariAssessment(_Assessment):
    method: Literal["mehari"]
    inputs: mehari.Inputs


class EbiosAssessment(_Assessment):
    method: Literal["ebios_rm"]
    inputs: ebios_rm.Inputs


# The method decides which inputs are allowed.
AssessmentCreate = Annotated[
    NistAssessment | IsoAssessment | OctaveAssessment | CrammAssessment | MehariAssessment
    | EbiosAssessment, Field(discriminator="method")]


class AssessmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    risk_id: UUID
    method: str
    method_version: str
    inputs: dict[str, Any]
    result: dict[str, Any]
    inherent_level: str
    residual_level: str | None  # None: assessed before M10-04 existed
    rationale: str
    role: str
    created_at: datetime
