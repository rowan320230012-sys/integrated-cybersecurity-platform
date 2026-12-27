"""Tests for M04-03 (anti-hallucination gate) and the M01-contract finding model."""

import uuid

import pytest
from pydantic import ValidationError

from redteam.report.models import Finding
from redteam.verify.gate import AntiHallucinationGate
from redteam.verify.results import Candidate, Evidence, VerificationResult

ASSET = "a1000000-0000-4000-8000-000000000003"
RUN = str(uuid.uuid4())


def _candidate(proven: bool) -> Candidate:
    vr = (VerificationResult(True, "proven by code", [Evidence("GET /x", "it happened")])
          if proven else VerificationResult.unproven("the model guessed; code did not prove it"))
    return Candidate(
        vector="xss", asset_id=ASSET, title="t", description="d",
        cwe="CWE-79", stride="tampering", mitre_attack_id="T1059.007",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cvss_score=6.1, severity="medium", poc="GET /x", verification=vr,
    )


def test_gate_keeps_only_proven():
    gate = AntiHallucinationGate(exercise_run_id=RUN)
    res = gate.filter([_candidate(True), _candidate(False), _candidate(False)])
    assert res.accepted_count == 1
    assert res.rejected_count == 2
    assert res.findings[0].verified is True
    # the exported finding carries the proof in its PoC
    assert "Verification evidence" in res.findings[0].poc


def test_finding_model_rejects_unverified():
    with pytest.raises(ValidationError):
        Finding(
            asset_id=ASSET, title="t", description="d", poc="x",
            cwe="CWE-79", stride="tampering", mitre_attack_id="T1059.007",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            cvss_score=6.1, severity="medium",
            verified=False, verification_method="none",  # <-- not allowed
        )


def test_finding_model_rejects_bad_cwe():
    with pytest.raises(ValidationError):
        Finding(
            asset_id=ASSET, title="t", description="d", poc="x",
            cwe="79",  # <-- must be CWE-79
            stride="tampering", mitre_attack_id="T1059.007",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            cvss_score=6.1, severity="medium",
            verified=True, verification_method="proven",
        )
