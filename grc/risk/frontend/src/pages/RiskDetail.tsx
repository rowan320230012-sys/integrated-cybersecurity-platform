import { useState } from "react";
import { Link, useParams } from "react-router";
import { useGet, useList, useSend } from "../lib/api";
import { useHost, useLevels } from "../lib/data";
import { label, when } from "../lib/format";
import type { Assessment, Finding, Incident, Risk, S, Treatment } from "../lib/types";
import { Dialog, Empty, Facts, Level, Load, Page, Panel, Problem, State } from "../ui/basic";
import { AssessmentResult } from "../ui/Assessment";
import { Form } from "../ui/Form";
import { NewTreatment, PlanFacts, TreatmentActions, nameOf } from "../ui/TreatmentParts";

export function PatchDialog({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const send = useSend("Retest recorded");
  return (
    <Dialog title="Record a patch retest" onClose={onClose}>
      <p style={{ marginBottom: "1rem" }}>{String(finding.data.title)}. Found {when(finding.detected_at)}.</p>
      <Form submit="Save retest" busy={send.isPending} error={send.error} onCancel={onClose} onSubmit={(body) => send.mutate({ path: `findings/${finding.finding_id}/patch`, body }, { onSuccess: onClose })}
        fields={[
          { name: "result", label: "Result", type: "select", options: [["verified", "Passed: the attack no longer works"], ["failed", "Failed: the attack still works"]] },
          { name: "checked_at", label: "Time of the retest (UTC)", type: "datetime", limit: "not_future", check: (v) => (v && new Date(`${v}Z`) <= new Date(finding.detected_at) ? "Must be after the finding was detected" : undefined) },
          { name: "evidence", label: "What was patched, and how was it retested?", type: "long" }]} />
    </Dialog>);
}

function LinkRow({ text, options, onLink, busy }: { text: string; options: [string, string][]; onLink: (id: string) => void; busy: boolean }) {
  const [id, setId] = useState("");
  if (!options.length) return null;
  return (
    <div className="toolbar" style={{ marginTop: "1rem", marginBottom: 0 }}><label className="filter"><span>{text}</span><select value={id} onChange={(e) => setId(e.target.value)}><option value="">Choose</option>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></label>
      <button className="btn" disabled={!id || busy} onClick={() => { onLink(id); setId(""); }}>Link</button></div>);
}

export default function RiskDetail() {
  const { id } = useParams();
  const risk = useGet<Risk>(`risks/${id}`, true);
  const history = useList<Assessment>(`risks/${id}/history`, true);
  const findings = useList<Finding>("findings", true);
  const incidents = useList<Incident>("incidents", true);
  const treatments = useGet<Treatment[]>(`risks/${id}/treatments`);
  const controls = useGet<S["RiskControlRead"][]>(`risks/${id}/controls`);
  const compliance = useGet<S["ComplianceRead"]>("compliance");
  const [treating, setTreating] = useState(false);
  const [patching, setPatching] = useState<Finding | null>(null);
  const link = useSend("Saved");
  const host = useHost();
  const { name } = useLevels();
  const last = history.data?.[0];

  return (
    <Load query={risk}>{(r) => {
      const mine = (findings.data ?? []).filter((f) => f.asset_id === r.asset_id);
      const seen = (incidents.data ?? []).filter((i) => i.asset_id === r.asset_id);
      const has = (row: { risk_ids: string[] }) => row.risk_ids.includes(r.risk_id);
      const linked = new Set((controls.data ?? []).map((c) => c.control_id));
      return (
        <Page title={r.title} intro={r.description} actions={<><Link className="btn" to={`/history?risk=${r.risk_id}`}>History</Link><button className="btn" onClick={() => setTreating(true)}>Treat</button><Link className="btn primary" to={`/assess?risk=${r.risk_id}`}>Assess</Link></>}>
          {link.error && <Problem error={link.error} />}
          <Panel><Facts items={[["Inherent risk", <Level method={r.method} value={r.inherent_level} />], ["Residual risk", <Level method={r.method} value={r.residual_level} empty="Not calculated" />], ["Method", name(r.method)], ["Asset", host(r.asset_id)], ["STRIDE", r.stride ? label(r.stride) : "None"], ["Owner", r.risk_owner], ["Added", when(r.created_at)]]} /></Panel>
          <div className="grid2">
            <Panel title="Why this level">
              <Load query={history} empty={<Empty title="Not assessed yet"><Link className="btn" to={`/assess?risk=${r.risk_id}`}>Assess this risk</Link></Empty>}>{() => <div className="stack-y"><AssessmentResult row={last!} /><p className="soft">{last!.rationale}. {when(last!.created_at)}</p></div>}</Load>
            </Panel>
            <Panel title="Treatments" note="Treatments do not change the risk level by themselves.">
              <Load query={treatments} empty={<Empty title="No treatment yet"><button className="btn" onClick={() => setTreating(true)}>Plan a treatment</button></Empty>}>{(rows) => (
                <div className="table-box"><table><caption className="sr">Treatments</caption><tbody>{rows.map((t) => <tr key={t.treatment_id}><td><strong>{label(t.strategy)}</strong><small>{nameOf(t)}</small><PlanFacts row={t} /></td><td><State value={t.state} /></td><td><TreatmentActions row={t} /></td></tr>)}</tbody></table></div>)}</Load>
            </Panel>
          </div>
          <div className="grid2">
            <Panel title="Verified findings" note="A verified finding raises inherent risk. A passed retest of every finding lowers residual risk.">
              <Load query={findings}>{() => mine.some(has) ? <ul className="plain-list">{mine.filter(has).map((f) => <li key={f.finding_id}>{String(f.data.title)} <State value={f.patch_status ?? "Open"} text={f.patch_status === "verified" ? "Patched" : f.patch_status === "failed" ? "Retest failed" : "Open"} /> <button className="btn small" onClick={() => setPatching(f)}>Record retest</button><br /><span className="soft">{String(f.data.cwe)}, {String(f.data.mitre_attack_id)}, found {when(f.detected_at)}</span></li>)}</ul> : <p className="soft">No finding is linked.</p>}</Load>
              <LinkRow text="Other findings on this asset" busy={link.isPending} options={mine.filter((f) => !has(f)).map((f) => [f.finding_id, String(f.data.title)])} onLink={(finding_id) => link.mutate({ path: `risks/${r.risk_id}/findings`, body: { finding_id } })} />
            </Panel>
            <Panel title="Incidents" note="An executed containment lowers residual risk while it still holds.">
              <Load query={incidents}>{() => seen.some(has) ? <ul className="plain-list">{seen.filter(has).map((i) => <li key={i.incident_id}>{label(String(i.data.alert_type))} ({i.mitre_attack_id}) <State value={i.containment_status} /></li>)}</ul> : <p className="soft">No incident is linked.</p>}</Load>
              <LinkRow text="Other incidents on this asset" busy={link.isPending} options={seen.filter((i) => !has(i)).map((i) => [i.incident_id, `${label(String(i.data.alert_type))}, ${when(i.detected_at)}`])} onLink={(incident_id) => link.mutate({ path: `risks/${r.risk_id}/incidents`, body: { incident_id } })} />
            </Panel>
          </div>
          <Panel title="Compliance controls" note="From the compliance part. A control does not change the risk level by itself.">
            <Load query={controls}>{(rows) => rows.length ? <ul className="plain-list">{rows.map((c) => <li key={c.control_id}>{c.control_id}{c.control ? <>: {c.control.title} <State value={c.control.state} /></> : ": not in the newest compliance file"} <button className="btn small" disabled={link.isPending} onClick={() => link.mutate({ path: `risks/${r.risk_id}/controls/${encodeURIComponent(c.control_id)}`, method: "DELETE" })}>Remove link</button></li>)}</ul> : <p className="soft">No control is linked.</p>}</Load>
            {compliance.data && <LinkRow text="Control that should reduce this risk" busy={link.isPending} options={compliance.data.controls.filter((c) => !linked.has(c.control_id)).map((c) => [c.control_id, `${c.control_id}: ${c.title}`])} onLink={(control_id) => link.mutate({ path: `risks/${r.risk_id}/controls`, body: { control_id } })} />}
            {compliance.error?.status === 404 && <p className="soft">No compliance data was read yet. <a href="/ui/compliance">Open the compliance link</a></p>}
          </Panel>
          {treating && <NewTreatment risk={r} onClose={() => setTreating(false)} />}
          {patching && <PatchDialog finding={patching} onClose={() => setPatching(null)} />}
        </Page>);
    }}</Load>);
}
