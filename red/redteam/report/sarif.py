"""
M04-04 — Chained JSON & SARIF 2.1.0 exporter.

Exports verified findings with CWE, STRIDE, MITRE ATT&CK ID, CVSS vector, reproducible PoC
and an ordered chain_steps array — the exact fields the shared M01 contract expects at
POST /api/v1/findings. For a chained finding the step sequence is preserved both in
properties.chain_steps (the M01 contract) and as a SARIF codeFlow (native SARIF), so the
report "represents the sequence of steps rather than a single flat record".
"""

from __future__ import annotations

from ..report.models import Finding

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_TO_LEVEL = {
    "critical": "error", "high": "error",
    "medium": "warning", "low": "note", "info": "note",
}


def finding_to_contract_json(f: Finding) -> dict:
    """The flat JSON a single finding becomes for POST /api/v1/findings (M01 contract)."""
    return {
        "finding_id": f.finding_id,
        "exercise_run_id": f.exercise_run_id,
        "asset_id": f.asset_id,
        "title": f.title,
        "description": f.description,
        "poc": f.poc,
        "cwe": f.cwe,
        "stride": f.stride.value,
        "mitre_attack_id": f.mitre_attack_id,
        "cvss_vector": f.cvss_vector,
        "cvss_score": f.cvss_score,
        "severity": f.severity.value,
        "verified": f.verified,
        "verification_method": f.verification_method,
        "chain_steps": [s.model_dump() for s in f.chain_steps],
        "detected_at": f.detected_at,
    }


def _code_flow(f: Finding) -> dict | None:
    if not f.chain_steps:
        return None
    locations = []
    for s in f.chain_steps:
        locations.append({
            "location": {
                "message": {"text": f"step {s.step}: {s.description}"
                                    + (f" | {s.observation}" if s.observation else "")},
                "physicalLocation": {
                    "artifactLocation": {"uri": (s.request or f.asset_id)},
                },
            }
        })
    return {"threadFlows": [{"locations": locations}]}


def finding_to_sarif_result(f: Finding) -> dict:
    result = {
        "ruleId": f.cwe,
        "level": _SEVERITY_TO_LEVEL.get(f.severity.value, "warning"),
        "message": {"text": f.title},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f"asset://{f.asset_id}"},
            }
        }],
        # The M01 contract fields live in properties (handoff: "each result carries the
        # finding fields inside its properties object").
        "properties": finding_to_contract_json(f),
    }
    cf = _code_flow(f)
    if cf:
        result["codeFlows"] = [cf]
    return result


def to_sarif(findings: list[Finding]) -> dict:
    # unique CWE rules
    rules = {}
    for f in findings:
        rules.setdefault(f.cwe, {
            "id": f.cwe,
            "name": f.cwe,
            "shortDescription": {"text": f"Weakness {f.cwe}"},
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "redteam-engine",
                    "informationUri": "https://example.invalid/cnc418-red",
                    "version": "0.1.0",
                    "rules": list(rules.values()),
                }
            },
            "results": [finding_to_sarif_result(f) for f in findings],
        }],
    }


def to_contract_json_list(findings: list[Finding]) -> list[dict]:
    return [finding_to_contract_json(f) for f in findings]


# ---------------------------------------------------------------------------
# GRC / handout field-name compatibility layer.
#
# The team's M01 finding contract (above) uses our own field names (asset_id, cwe, stride,
# mitre_attack_id, poc). The CNC 418 handout's "Red Team -> GRC" table (page 4/13) names the
# same data differently: target_asset, cwe_id, stride_category, mitre_technique_id,
# exploit_status, verified_poc. Rather than rename our internal model (and break the M01
# contract both sides already agreed in DEP-01), we emit an ADDITIONAL alias view with the
# handout's exact names. One source of truth (the Finding), two field vocabularies.
# ---------------------------------------------------------------------------

def finding_to_grc_contract_json(f: Finding) -> dict:
    """A single finding using the handout's Red->GRC field names (page 4/13)."""
    return {
        "finding_id": f.finding_id,
        "exercise_run_id": f.exercise_run_id,
        "target_asset": f.asset_id,
        "title": f.title,
        "description": f.description,
        "cwe_id": f.cwe,
        "stride_category": f.stride.value,
        "mitre_technique_id": f.mitre_attack_id,
        "cvss_vector": f.cvss_vector,
        "cvss_score": f.cvss_score,
        "severity": f.severity.value,
        # the handout asks for exploit_status; every exported finding is code-verified.
        "exploit_status": "verified" if f.verified else "unverified",
        "verified_poc": f.poc,
        "chain_steps": [s.model_dump() for s in f.chain_steps],
        "detected_at": f.detected_at,
    }


def to_grc_contract_json_list(findings: list[Finding]) -> list[dict]:
    return [finding_to_grc_contract_json(f) for f in findings]
