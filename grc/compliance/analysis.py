"""M09-03 gaps and drift, M09-04 traceability, M08-03 policies, E03-01 conflicts."""
import json
from itertools import product

from grc.compliance import inputs, store
from grc.compliance.facets import FACETS, plain
from grc.compliance.mapping import cite, compare, periods, strictest, unmet_limit

# Which requirement a successful attack shows to be failing. Unknown CWE -> manual review.
CWE_FACETS = {
    "CWE-89": ["dev.secure", "test.security"], "CWE-79": ["dev.secure", "test.security"],
    "CWE-918": ["dev.secure"], "CWE-352": ["dev.secure"],
    "CWE-639": ["access.least_privilege"], "CWE-862": ["access.least_privilege"],
    "CWE-863": ["access.least_privilege"], "CWE-284": ["access.least_privilege"],
    "CWE-287": ["access.mfa"], "CWE-384": ["access.mfa"],
    "CWE-319": ["crypto.transit"], "CWE-312": ["crypto.rest"], "CWE-778": ["log.record"],
    "CWE-1427": ["ai.oversight", "ai.monitor"],
}
# data.standard names used by M01's assets -> our framework names
ASSET_STANDARDS = {"ISO27001", "ISO42001", "GDPR", "PCI-DSS", "EGYPT-PDPL"}


def controls() -> list[dict]:
    """The company's controls (mock data we invented for the fictional company), with the
    newest state a person recorded on the Gaps page."""
    log, out = store.control_log(), []
    for c in json.loads((store.HERE / "data" / "controls.json").read_text(encoding="utf-8")):
        changes = log.get(c["control_id"], [])
        if changes:
            c = {**c, "status": changes[-1]["status"], "note": changes[-1]["note"]}
        out.append({**c, "changes": changes})
    return out


def set_control(control_id: str, status: str, reviewer: str, note: str) -> None:
    if control_id not in {c["control_id"] for c in controls()}:
        raise ValueError("unknown control")
    store.set_control(control_id, status, reviewer, note)


def decide(item: str, status: str, reviewer: str, note: str) -> None:
    """Save a decision, but only about a mapping or a conflict that exists."""
    if item.startswith("conflict:"):
        known, allowed = any(c["id"] == item for c in conflicts()), ("resolved",)
    else:
        allowed = ("approved", "rejected")
        pair = [store.clause(i) for i in item.removeprefix("ai:").split("|")]
        known = len(pair) == 2 and all(pair) and pair[0]["framework"] != pair[1]["framework"]
        if known:
            known = store.ai_mapping(item) if item.startswith("ai:") else (
                (found := compare(*pair)) is not None and found["id"] == item)
    if not known:
        raise ValueError("there is no such mapping or conflict")
    if status not in allowed:
        raise ValueError("this decision does not fit this item")
    store.review(item, status, reviewer, note)


def drift() -> list[dict]:
    assets, out = inputs.assets(), []
    for f in inputs.findings():
        asset = assets.get(f["asset_id"], {})
        facets = set(CWE_FACETS.get(f["cwe"], []))
        applicable = set(asset.get("applicable_standards", [])) & ASSET_STANDARDS
        out.append({"finding": f, "hostname": asset.get("hostname", "unknown asset"), "facets": sorted(facets),
                    "controls": [c for c in controls() if facets & set(c["covers"])],
                    "clauses": [c for c in store.clauses() if c["framework"] in applicable
                                and facets & set(c["facets"])],
                    "manual_review": not facets,
                    "fixed": f["patch_status"] == "verified"})
    return out


def control_states() -> dict[str, str]:
    """implemented / partial / missing as declared, or 'drifted' when an attack proved otherwise."""
    # a finding whose patch passed its retest no longer proves the control wrong
    drifted = {c["control_id"] for d in drift() if not d["fixed"] for c in d["controls"]}
    return {c["control_id"]: "drifted" if c["control_id"] in drifted and c["status"] != "missing"
            else c["status"] for c in controls()}


def facet_states() -> dict[str, str]:
    order = {"implemented": 0, "drifted": 1, "partial": 2, "missing": 3}
    states, out = control_states(), {}
    for c in controls():
        for facet in c["covers"]:
            state = states[c["control_id"]]
            if facet not in out or order[state] > order[out[facet]]:
                out[facet] = state  # the weakest control decides
    return out


def gaps(framework: str) -> list[dict]:
    """Every requirement of the framework that is not fully met today."""
    states, rows = facet_states(), []
    for c in store.clauses(framework=framework):
        for facet in c["facets"]:
            state = states.get(facet, "missing")
            if state != "implemented":
                rows.append({"clause": c, "facet": facet, "requirement": FACETS[facet][1], "state": state})
        if any(s.get("obligation") and not s["facets"] for s in c["statements"]):
            rows.append({"clause": c, "facet": "", "requirement": "not recognised: a person must read this",
                         "state": "needs review"})
    return rows


def beyond(framework_a: str, framework_b: str) -> list[dict]:
    """What complying with A would still miss in B: requirements, and stricter time limits."""
    all_a, out = store.clauses(framework=framework_a), []
    in_a = {f for c in all_a for f in c["facets"]}
    report = "incident.notify_authority"
    limit = strictest([p for c in all_a for p in periods(c, report)], report)
    if limit is not None and limit <= 72:
        in_a.add("incident.72h")  # reporting within 2 hours is also reporting within 72
    for c in store.clauses(framework=framework_b):
        facets = set(c["facets"])
        missing = [plain(facets - in_a)] if facets - in_a else []
        # the 72-hour facet repeats the limit of the report itself
        missing += filter(None, (unmet_limit(framework_a, all_a, c, f)
                                 for f in sorted(facets & in_a - {"incident.72h"})))
        if missing:
            out.append({"clause": c, "missing": "; ".join(missing)})
    return out


def policies() -> list[dict]:
    """Three tiers per topic, built from the clauses so every line traces back to a citation."""
    by_facet = {}
    for c in store.clauses():
        for facet in c["facets"]:
            by_facet.setdefault(facet, []).append(cite(c))
    out = []
    for topic in dict.fromkeys(v[0] for v in FACETS.values()):
        used = [f for f, v in FACETS.items() if v[0] == topic and f in by_facet]
        if not used:
            continue
        key = topic.upper()
        out.append({
            "topic": topic,
            "policy": {"id": f"POL-{key}", "statement":
                       f"Management of the online payment company requires that it will {plain(used)}. "
                       "The CISO owns this policy and reviews it every year."},
            "standard": {"id": f"STD-{key}", "parent": f"POL-{key}", "requirements":
                         [{"id": f"STD-{key}-{n}", "facet": f, "text": f"The company must {FACETS[f][1]}.",
                           "citations": by_facet[f]} for n, f in enumerate(used, 1)]},
            "procedure": {"id": f"SOP-{key}", "parent": f"STD-{key}", "steps":
                          [{"id": f"SOP-{key}-{n}", "implements": f"STD-{key}-{n}", "text": FACETS[f][2]}
                           for n, f in enumerate(used, 1)]},
        })
    return out


# Which of our policies each policy name of the risk part means. Our proposal: a person may correct it.
RISK_POLICY_NAMES = {
    "Monitoring and logging policy": "POL-LOGGING",
    "Incident response policy": "POL-INCIDENT",
    "Incident record policy": "POL-INCIDENT",
    "Breach notification policy": "POL-INCIDENT",
    "Vulnerability management policy": "POL-TESTING",
}


def policy_advice() -> dict[str, list[dict]]:
    """After-action advice per policy id. Key "": none of our policies covers that subject.
    It is only shown. The policies stay as they are until a person changes them."""
    ours, out = {p["policy"]["id"] for p in policies()}, {}
    for item in inputs.policy_recommendations():
        key = RISK_POLICY_NAMES.get(item["policy"], "")
        out.setdefault(key if key in ours else "", []).append(
            {**item, "review": "signed by the CISO" if item["review_status"] == "SIGNED" else "draft, not signed"})
    return out


def policies_markdown() -> str:
    lines, advice = ["# Policy hierarchy (draft generated from the knowledge base; needs CISO approval)"], policy_advice()

    def proposed(key):
        return [f"- Proposed after an incident on {a['hostname']} (review {a['review']}), {a['policy']}: "
                f"{a['recommendation']}" for a in advice.get(key, [])]
    if "" in advice:
        lines += ["\n## Subjects with no policy here", *proposed("")]
    for p in policies():
        lines += [f"\n## {p['policy']['id']}: {p['topic']}", p["policy"]["statement"], *proposed(p["policy"]["id"]),
                  f"\n### {p['standard']['id']} (under {p['standard']['parent']})"]
        lines += [f"- **{r['id']}** {r['text']} _Source: {', '.join(r['citations'])}_" for r in p["standard"]["requirements"]]
        lines += [f"\n### {p['procedure']['id']} (under {p['procedure']['parent']})"]
        lines += [f"{n}. **{s['id']}** (implements {s['implements']}) {s['text']}" for n, s in enumerate(p["procedure"]["steps"], 1)]
    return "\n".join(lines) + "\n"


def trace(control_id: str) -> dict | None:
    """Clause -> control -> policy/SOP -> Red/Blue evidence -> risk item."""
    control = next((c for c in controls() if c["control_id"] == control_id), None)
    if not control:
        return None
    covers = set(control["covers"])
    documents = []
    for p in policies():
        for req, step in zip(p["standard"]["requirements"], p["procedure"]["steps"]):
            if req["facet"] in covers:
                documents.append({"policy": p["policy"]["id"], "standard": req["id"], "sop": step["id"]})
    risks, source = inputs.risks()
    found = [d["finding"] for d in drift() if control_id in {c["control_id"] for c in d["controls"]}]
    hits = {(f["asset_id"], f["mitre_attack_id"]) for f in found}  # same asset AND same technique
    evidence = [{"type": "Red finding", "id": f["finding_id"], "title": f["title"], "source": f["source"],
                 "patched": f["patch_status"] == "verified"} for f in found]
    evidence += [{"type": "Blue incident", "id": i["incident_id"], "title": i["alert_type"], "source": i["source"]}
                 for i in inputs.incidents() if (i["asset_id"], i["mitre_attack_id"]) in hits]
    return {"control": control, "state": control_states()[control_id],
            "clauses": [{"id": c["id"], "citation": cite(c)} for c in store.clauses() if covers & set(c["facets"])],
            "documents": documents, "evidence": evidence,
            "risk_items": [r for r in risks if control_id in r["control_ids"]], "risk_source": source}


def export() -> dict:
    """The hand-over file for Member 5 (risk) and for later integration."""
    states = control_states()
    return {"schema": "compliance-export/0.1 (proposed, not agreed)", "generated_at": store.now(),
            "controls": [{**c, "state": states[c["control_id"]]} for c in controls()],
            "gaps": [{"framework": f, "citation": cite(g["clause"]), "requirement": g["requirement"], "state": g["state"],
                      "control_ids": [c["control_id"] for c in controls() if g["facet"] in c["covers"]]}
                     for f in store.frameworks() for g in gaps(f)],
            "traces": [trace(c["control_id"]) for c in controls()]}


KEEP = {"log.retain": ("logs", "Logs often contain personal data (usernames, IP addresses)."),
        "data.retain": ("records", "Business records often contain personal data (names, transactions).")}


def conflicts() -> list[dict]:
    """A duty to KEEP records meeting a duty to DELETE data. A person decides; we never do."""
    everything = store.clauses()
    keep = [c for c in everything if KEEP.keys() & set(c["facets"])]
    erase = [c for c in everything if "data.delete" in c["facets"]
             and c["scope"] in ("personal data", "as defined in the document")]
    reviews, out = store.reviews(), []
    for k, e in product(keep, erase):
        if k["framework"] == e["framework"]:
            continue
        # a clause with no stated period leaves the company free to choose one: no conflict
        if "[organization-defined]" in k["text"]:
            continue
        item = f"conflict:{k['id']}|{e['id']}"
        kinds = [KEEP[f] for f in KEEP if f in k["facets"]]
        out.append({"id": item, "keep": k, "erase": e,
                    "keep_text": [s["text"] for s in k["statements"] if KEEP.keys() & set(s["facets"])],
                    "erase_text": [s["text"] for s in e["statements"] if "data.delete" in s["facets"]],
                    "why": (f"{cite(k)} requires {' and '.join(w for w, _ in kinds)} to be kept, while {cite(e)} requires personal data to be deleted. "
                            f"{' '.join(why for _, why in kinds)} This is a POTENTIAL conflict: "
                            "erasure laws can make exceptions for legal duties, and a contractual standard such as "
                            "PCI DSS is not automatically one. Legal review is needed."),
                    "review": reviews.get(item, {"status": "open"})})
    return out
