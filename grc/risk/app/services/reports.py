"""The two M12 reports. PDF and JSON are made from the same Report, so they say the same."""
from datetime import datetime
from uuid import UUID

from sqlalchemy.orm import Session

from grc.risk.app.db.models import utc_now
from grc.risk.app.domain import breach
from grc.risk.app.domain.report import Report, Section
from grc.risk.app.ingestion.fixtures import load_assets
from grc.risk.app.services import aar, bia, breaches, continuity, vendors

LIMIT = 200


def _when(moment: datetime | str | None) -> str:
    if moment is None:
        return "-"
    if isinstance(moment, str):
        moment = datetime.fromisoformat(moment)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _words(text: str) -> str:
    return text.replace("_", " ").capitalize()


def after_action(session: Session, aar_id: UUID) -> Report:
    review = aar.view(session, aar.get(session, aar_id))
    c = review.content
    incident, asset, plan = c["incident"], c["asset"], c["recovery_plan"]
    if review.status == "SIGNED":
        signature = (f"Signed by {review.signer_name}, {_when(review.signed_at)}. "
                     f"Seal: {_words(review.seal_status)} ({review.seal})")
    else:
        signature = "DRAFT, not signed by the CISO"
    facts = {
        "Status": signature, "Version": f"{review.version}, {_when(review.created_at)}",
        "Incident": f"{_words(incident['alert_type'])} ({incident['incident_id']})",
        "Asset": f"{asset['hostname']}, owner {asset['owner']}, "
                 f"criticality tier {asset['effective_tier']}",
        "ATT&CK": incident["mitre_attack_id"]}
    if not c["resolved"]:
        facts["Note"] = "Interim: the incident is not resolved yet"
    if review.incident_changed:
        facts["Warning"] = "The incident was updated after this version was written"
    action = incident["containment"]
    sections = [
        Section(title="Timeline", columns=["Time", "Event"],
                rows=[[_when(e["at"]), _words(e["what"])] for e in c["timeline"]],
                text=[f"Containment: {_words(action['action'])}, {_words(action['status'])}, "
                      f"approved by {action['approved_by'] or 'nobody'}"]),
        Section(title="Response times against targets",
                text=[f"Targets: {c['targets_status']}", *c["differences"]],
                columns=["Time", "Result", "Details"],
                rows=[[m["name"].upper(), _words(m["result"]), m["text"]] for m in c["metrics"]]),
        Section(title="Findings with the same technique on this asset",
                text=[] if c["findings"] else ["None known"], columns=["Finding", "Patch"]
                if c["findings"] else [],
                rows=[[f["title"], _words(f["patch_status"] or "not checked")]
                      for f in c["findings"]]),
        Section(title="Recovery plan and vendors", text=[
            f"Recovery plan: {_words(plan['status']) if plan else 'none'}",
            *(f"Vendor {v['name']}: {_words(v['status'])}" for v in c["vendors"])]),
        Section(title="Breach notices", text=[] if c["notices"] else ["No breach case"],
                columns=["Case", "Notice", "Status", "Deadline"] if c["notices"] else [],
                rows=[[n["case"], f"{n['regime']}: {n['to']}", _words(n["status"]),
                       _when(n["deadline"])]
                      for n in c["notices"]]),
        Section(title="Policy recommendations",
                text=["Written by fixed rules from the facts in the last column, "
                      "not by an AI model."],
                columns=["Policy", "Recommendation", "Because"],
                rows=[[r["policy"], r["recommendation"], "\n".join(r["because"])]
                      for r in c["recommendations"]]),
        Section(title="Lessons learned", text=[c["notes"] or "No notes were written"])]
    if review.sign_rationale:
        sections.append(Section(title="CISO decision", text=[review.sign_rationale]))
    return Report(title="After-Action Review", facts=facts, sections=sections)


def resilience(session: Session) -> Report:
    """Where recovery, vendors and notices stand now."""
    plans = {row.asset_id: row.result for row in continuity.list_plans(session)}
    suppliers, cases = vendors.list_vendors(session), breaches.list_cases(session, LIMIT, 0)
    return Report(
        title="Business continuity report", facts={"Written": _when(utc_now())}, sections=[
            Section(title="Business services", columns=["Service", "Tier", "MTD (min)", "Result"],
                    rows=[[s.name, str(s.criticality_tier), str(s.mtd_minutes),
                           "\n".join(f"{a.hostname}: {p}" for a in s.assets for p in a.problems)
                           or "OK"] for s in continuity.list_services(session)]),
            Section(title="Recovery times and plans", text=["Rule: RTO + WRT <= MTD. RPO is "
                                                            "checked on its own."],
                    columns=["Asset", "RTO + WRT / MTD (min)", "RPO (min)", "Plan"],
                    rows=[[r.hostname, f"{r.timeline.recovery_minutes} / {r.times.mtd_minutes}",
                           str(r.times.rpo_minutes),
                           "\n".join([_words(plans[r.asset_id].status), *(
                               c.text for c in plans[r.asset_id].checks if not c.passed)])
                           if r.asset_id in plans else "No plan"] for r in bia.current(session)]),
            Section(title="Vendors", columns=["Vendor", "Status", "Gaps"],
                    rows=[[v.name, _words(v.status), "\n".join(
                        [*(g.text for g in v.sla.gaps),
                         *(f"Clause on {_words(name).lower()}: {state}"
                           for name, state in v.sla.scan.topics.items()
                           if state in ("flagged", "missing"))]) if v.sla else "-"]
                          for v in suppliers]),
            Section(title="Breach notices", text=[breach.RULES.note],
                    columns=["Case", "Notice", "Status", "Deadline"],
                    rows=[[f"{case.title} ({load_assets()[case.asset_id].hostname}, "
                           f"{case.status.lower()})", f"{c.regime_name}: {c.to}",
                           _words(c.status), _when(c.deadline)]
                          for case in cases for c in case.clocks])])
