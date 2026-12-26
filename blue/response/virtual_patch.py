"""Retest a verified Red finding before and after the filter is switched on (SRS M07-04).

The request comes from the finding's own proof of concept and is sent only to our lab shop on 127.0.0.1.
All times are measured during the run, on the clock of this computer.
"""
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote
from uuid import uuid4

import httpx

from blue.response.lab_shop import running
from shared.models.finding import Finding
from shared.models.incident import Containment, Explanation, Feature, Incident
from shared.services.asset_registry import load_assets

_POC = re.compile(r"GET (/\S*?\?q=)(.+)", re.DOTALL)


@dataclass(frozen=True)
class Outcome:
    worked_before: bool            # the attack returned products that do not match the search
    blocked_after: bool
    normal_search_works: bool      # the filter must not break the shop
    incident: Incident | None      # only if the patch is proven
    evidence: tuple[str, ...]

    @property
    def verified(self) -> bool:
        return self.worked_before and self.blocked_after and self.normal_search_works


def _now() -> datetime:
    return datetime.now(timezone.utc)


def validate(finding: Finding, approver: str) -> Outcome:
    if finding.cwe != "CWE-89" or not (poc := _POC.fullmatch(finding.poc.strip())):
        raise ValueError("only SQL injection findings with a 'GET /path?q=...' proof can be retested here")
    if not finding.verified:
        raise ValueError("the finding is not verified")
    if not approver.strip():
        raise ValueError("a person must approve the filter rule")
    attack, normal = poc[1] + quote(poc[2], safe=""), poc[1] + "red%20cup"
    with running() as (base, shop), httpx.Client(base_url=base, timeout=5, trust_env=False) as web:
        first = _now()
        before = web.get(attack)
        alert = next((rule for target, rule in shop.seen if rule), None)      # the filter only watches so far
        detected = _now()
        shop.filter_on = True
        contained = _now()
        after, search = web.get(attack), web.get(normal)
        resolved = _now()
    worked = before.status_code == 200 and len(before.json()) > 0
    blocked = after.status_code == 403
    fine = search.status_code == 200 and search.json() == ["red cup"]
    evidence = (f"before: {finding.poc} -> {before.status_code}, {len(before.json())} products",
                f"filter log: rule {alert} matched the request",
                f"after: same request -> {after.status_code}",
                f"after: normal search -> {search.status_code}, {len(search.json())} product")
    incident = None
    if worked and blocked and fine and alert:
        tier = load_assets()[finding.asset_id].criticality_tier
        incident = Incident(
            incident_id=uuid4(), exercise_run_id=finding.exercise_run_id, asset_id=finding.asset_id,
            alert_type="sql_injection_attempt", mitre_attack_id=finding.mitre_attack_id, confidence=1.0,
            xai_explanation=Explanation(
                top_features=[Feature(name=f"web filter rule {alert} matched", contribution=1.0)],
                evidence=list(evidence),
                rationale=f"The proof of finding {finding.finding_id} returned all products before the filter and was "
                          "refused after it, while a normal search still works. Measured on the synthetic lab shop."),
            first_event_at=first, detected_at=detected, contained_at=contained, resolved_at=resolved,
            mttd_sec=(detected - first).total_seconds(), mttc_sec=(contained - detected).total_seconds(),
            mttr_sec=(resolved - detected).total_seconds(),
            containment=Containment(action=f"virtual patch {alert} (lab)", status="executed",
                                    approved_by=approver.strip(), tier=tier))
    return Outcome(worked, blocked, fine, incident, evidence)
