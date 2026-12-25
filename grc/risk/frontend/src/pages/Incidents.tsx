import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useList, useSend } from "../lib/api";
import { STRIDE, useAssets, useHost, useRisks } from "../lib/data";
import { label, seconds, when } from "../lib/format";
import type { Finding, Incident, Review, S } from "../lib/types";
import { Dialog, Facts, Load, Note, Page, Panel, State, Tabs } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Table } from "../ui/Table";
import { PatchDialog } from "./RiskDetail";

const data = (i: Incident) => i.data as unknown as S["Incident"];
const about = (f: Finding) => f.data as unknown as S["Finding"];
const span = (a?: string | null, b?: string | null) => (a && b ? (new Date(b).getTime() - new Date(a).getTime()) / 1000 : null);

function LinkRisk({ asset, linked, onLink, busy }: { asset: string; linked: string[]; onLink: (risk: string) => void; busy: boolean }) {
  const risks = useRisks();
  const [id, setId] = useState("");
  const free = (risks.data ?? []).filter((r) => r.asset_id === asset && !linked.includes(r.risk_id));
  return (
    <><h3>Risks</h3>{linked.length ? <ul className="plain-list">{linked.map((r) => <li key={r}><Link to={`/risks/${r}`}>{risks.data?.find((x) => x.risk_id === r)?.title ?? r}</Link></li>)}</ul> : <p className="soft">Not linked to a risk.</p>}
      {free.length > 0 && <div className="toolbar"><label className="filter"><span>Risks on the same system</span><select value={id} onChange={(e) => setId(e.target.value)}><option value="">Choose</option>{free.map((r) => <option key={r.risk_id} value={r.risk_id}>{r.title}</option>)}</select></label><button className="btn" disabled={!id || busy} onClick={() => { onLink(id); setId(""); }}>Link</button></div>}</>);
}

function IncidentView({ row, onClose }: { row: Incident; onClose: () => void }) {
  const d = data(row);
  const host = useHost();
  const go = useNavigate();
  const link = useSend("Incident linked");
  const write = useSend<Review>("Review drafted");
  const x = d.xai_explanation;
  return (
    <Dialog title={`${label(d.alert_type)} on ${host(row.asset_id)}`} wide onClose={onClose}><div className="stack-y">
      {(link.error ?? write.error) && <Note kind="bad">{(link.error ?? write.error)!.message}</Note>}
      <Facts items={[["ATT&CK technique", row.mitre_attack_id], ["Confidence", `${Math.round(d.confidence * 100)}%`], ["Containment", <><State value={row.containment_status} /> {label(d.containment.action)}</>], ["Approved by", d.containment.approved_by ?? "Not recorded"], ["Started", when(d.first_event_at)], ["Detected", when(d.detected_at)], ["Contained", when(d.contained_at)], ["Resolved", when(d.resolved_at)]]} />
      <h3>Why the detector raised it</h3><p>{x.rationale}</p>
      <Bars caption="Strongest signals" items={x.top_features.map((f) => ({ key: f.name, name: label(f.name), value: Math.abs(f.contribution), tone: f.contribution < 0 ? "muted" : "main", text: f.contribution.toFixed(2) }))} />
      {x.evidence.length > 0 && <ul className="plain-list">{x.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>}
      <LinkRisk asset={row.asset_id} linked={row.risk_ids} busy={link.isPending} onLink={(r) => link.mutate({ path: `risks/${r}/incidents`, body: { incident_id: row.incident_id } })} />
      <div className="actions"><button className="btn primary" disabled={write.isPending} onClick={() => write.mutate({ path: `incidents/${row.incident_id}/aar`, body: {} }, { onSuccess: (r) => go(`/reviews/${r.aar_id}`) })}>Write an after-action report</button><Link className="btn" to={`/breaches?incident=${row.incident_id}`}>Personal data affected</Link></div>
    </div></Dialog>);
}

export default function Incidents() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "findings" ? "findings" : "incidents";
  const incidents = useList<Incident>("incidents", true);
  const findings = useList<Finding>("findings", true);
  const assets = useAssets();
  const host = useHost();
  const [open, setOpen] = useState("");
  const [finding, setFinding] = useState("");
  const [patching, setPatching] = useState<Finding | null>(null);
  const link = useSend("Finding linked");
  const row = incidents.data?.find((i) => i.incident_id === open);
  const f = findings.data?.find((x) => x.finding_id === finding);
  const hosts = (assets.data ?? []).map((a): [string, string] => [a.asset_id, a.hostname]);
  const patch = (x: Finding) => <State value={x.patch_status ?? "Open"} text={x.patch_status === "verified" ? "Patched" : x.patch_status === "failed" ? "Retest failed" : "Open"} />;
  return (
    <Page title="Incident management" intro="Incidents and verified findings that reached this system, and the risks they change.">
      <Tabs value={tab} onChange={(t) => setParams(t === "findings" ? { tab: t } : {})} tabs={[["incidents", `Incidents${incidents.data ? ` (${incidents.data.length})` : ""}`], ["findings", `Findings${findings.data ? ` (${findings.data.length})` : ""}`]]} />
      {tab === "incidents" ? <Load query={incidents}>{(rows) => (
        <>
          {rows.length > 0 && <Panel title="Incidents by containment"><Bars caption="Incidents by containment" items={["executed", "pending_approval", "rejected", "failed"].map((s) => ({ key: s, name: <State value={s} />, value: rows.filter((i) => i.containment_status === s).length }))} /></Panel>}
          <Panel note="Incidents arrive through the incident webhook. They cannot be typed in here, so that the record stays what the detector reported."><Table caption="Incidents" noun="incident" rows={rows} id={(i) => i.incident_id} empty="No incidents received yet" emptyText="They appear here when the detection system sends them." search={(i) => `${data(i).alert_type} ${label(data(i).alert_type)} ${i.mitre_attack_id} ${host(i.asset_id)}`}
            filters={[{ name: "System", options: hosts, test: (i, v) => i.asset_id === v }, { name: "Containment", options: ["pending_approval", "executed", "rejected", "failed"].map((s) => [s, label(s)]), test: (i, v) => i.containment_status === v }, { name: "Resolved", options: [["yes", "Resolved"], ["no", "Not resolved"]], test: (i, v) => Boolean(data(i).resolved_at) === (v === "yes") }]}
            columns={[{ head: "Incident", sort: (i) => data(i).alert_type, cell: (i) => <><strong>{label(data(i).alert_type)}</strong><small>{i.mitre_attack_id}</small></> }, { head: "System", sort: (i) => host(i.asset_id), cell: (i) => host(i.asset_id) }, { head: "Detected", sort: (i) => i.detected_at, cell: (i) => when(i.detected_at) },
              { head: "To contain", number: true, sort: (i) => span(data(i).detected_at, data(i).contained_at) ?? Infinity, cell: (i) => seconds(span(data(i).detected_at, data(i).contained_at)) }, { head: "To resolve", number: true, sort: (i) => span(data(i).detected_at, data(i).resolved_at) ?? Infinity, cell: (i) => seconds(span(data(i).detected_at, data(i).resolved_at)) },
              { head: "Containment", cell: (i) => <State value={i.containment_status} /> }, { head: "Risks", number: true, sort: (i) => i.risk_ids.length, cell: (i) => i.risk_ids.length }, { head: "", cell: (i) => <button className="btn small" onClick={() => setOpen(i.incident_id)}>Open</button> }]} /></Panel>
        </>)}</Load> : <Load query={findings}>{(rows) => (
        <Panel note="Findings arrive through the finding webhook, and only verified ones are accepted."><Table caption="Findings" noun="finding" rows={rows} id={(x) => x.finding_id} empty="No findings received yet" emptyText="They appear here when the testing team sends a verified finding." search={(x) => `${about(x).title} ${about(x).cwe} ${about(x).mitre_attack_id} ${host(x.asset_id)}`}
          filters={[{ name: "System", options: hosts, test: (x, v) => x.asset_id === v }, { name: "Severity", options: ["critical", "high", "medium", "low", "info"].map((s) => [s, label(s)]), test: (x, v) => about(x).severity === v }, { name: "STRIDE", options: STRIDE.map((s) => [s, label(s)]), test: (x, v) => x.stride === v }, { name: "Patch", options: [["open", "Open"], ["verified", "Patched"], ["failed", "Retest failed"]], test: (x, v) => (x.patch_status ?? "open") === v }]}
          columns={[{ head: "Finding", sort: (x) => about(x).title, cell: (x) => <><strong>{about(x).title}</strong><small>{about(x).cwe}, {about(x).mitre_attack_id}</small></> }, { head: "System", sort: (x) => host(x.asset_id), cell: (x) => host(x.asset_id) }, { head: "Severity", number: true, sort: (x) => about(x).cvss_score, cell: (x) => `${label(about(x).severity)}, ${about(x).cvss_score.toFixed(1)}` }, { head: "STRIDE", sort: (x) => x.stride, cell: (x) => label(x.stride) }, { head: "Detected", sort: (x) => x.detected_at, cell: (x) => when(x.detected_at) }, { head: "Patch", cell: patch }, { head: "", cell: (x) => <button className="btn small" onClick={() => setFinding(x.finding_id)}>Open</button> }]} /></Panel>)}</Load>}
      {row && <IncidentView row={row} onClose={() => setOpen("")} />}
      {f && !patching && <Dialog title={about(f).title} wide onClose={() => setFinding("")}><div className="stack-y">{link.error && <Note kind="bad">{link.error.message}</Note>}<Facts items={[["System", host(f.asset_id)], ["Severity", `${label(about(f).severity)}, CVSS ${about(f).cvss_score.toFixed(1)}`], ["Weakness", about(f).cwe], ["ATT&CK technique", about(f).mitre_attack_id], ["STRIDE", label(f.stride)], ["Detected", when(f.detected_at)], ["Verified by", about(f).verification_method ? label(about(f).verification_method) : "Not recorded"], ["Patch", patch(f)]]} /><p>{about(f).description}</p><p className="mono">{about(f).cvss_vector}</p>
        <LinkRisk asset={f.asset_id} linked={f.risk_ids} busy={link.isPending} onLink={(r) => link.mutate({ path: `risks/${r}/findings`, body: { finding_id: f.finding_id } })} /><button className="btn primary" onClick={() => setPatching(f)}>Record patch retest</button></div></Dialog>}
      {patching && <PatchDialog finding={patching} onClose={() => setPatching(null)} />}
    </Page>);
}
