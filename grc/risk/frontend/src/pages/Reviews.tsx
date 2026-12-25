import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useGet, useList, useSend } from "../lib/api";
import { useHost } from "../lib/data";
import { label, seconds, when } from "../lib/format";
import { useRole } from "../lib/session";
import type { Incident, Review, S } from "../lib/types";
import { Dialog, Empty, Facts, Load, Note, Page, Panel, State } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Form } from "../ui/Form";
import { Table } from "../ui/Table";

type Content = { incident: { alert_type: string }; asset: { hostname: string }; resolved: boolean; notes: string | null; recommendations: unknown[] };
const of = (r: Review) => r.content as unknown as Content;
const TIMES: [string, string, string][] = [["mttd", "Detect", "First event to detection"], ["mttc", "Contain", "Detection to containment"], ["mttr", "Resolve", "Detection to resolution"]];

function One({ id }: { id: string }) {
  const review = useGet<Review>(`aars/${id}`, true);
  const report = useGet<S["Report"]>(`aars/${id}/report.json`, true);
  const all = useList<Review>("aars");
  const role = useRole();
  const go = useNavigate();
  const sign = useSend("Report signed");
  const write = useSend<Review>("New version drafted");
  return (
    <Load query={review}>{(r) => {
      const newest = !(all.data ?? []).some((x) => x.incident_id === r.incident_id && x.version > r.version);
      const again = r.incident_changed || !newest;
      return (
        <Page title={`After-action report: ${label(of(r).incident.alert_type)}`} intro={`${of(r).asset.hostname}, version ${r.version}, written ${when(r.created_at)}`} actions={<><a className="btn" href={`/api/v1/aars/${id}/report.pdf`}>PDF</a><a className="btn" href={`/api/v1/aars/${id}/report.json`} download={`aar-${id}.json`}>JSON</a><button className="btn" disabled={write.isPending} onClick={() => write.mutate({ path: `incidents/${r.incident_id}/aar`, body: { notes: of(r).notes } }, { onSuccess: (n) => go(`/reviews/${n.aar_id}`) })}>Write a new version</button></>}>
          {write.error && <Note kind="bad">{write.error.message}</Note>}
          {r.seal_status === "broken" && <Note kind="bad"><strong>The seal does not match.</strong> This report was changed after it was signed, or the signing key was changed.</Note>}
          {r.seal_status === "cannot_check" && <Note kind="warn">The seal cannot be checked, because GRC_SIGNING_KEY is not set.</Note>}
          {again && <Note kind="warn">{r.incident_changed ? "The incident changed after this was written." : "A newer version of this report exists."}</Note>}
          <Panel><Facts items={[["State", <State value={r.status} />], ["Seal", <State value={r.seal_status} />], ["Signed by", r.signer_name ?? "Nobody yet"], ["Signed", r.signed_at ? when(r.signed_at) : "Not signed"]]} />{r.sign_rationale && <p style={{ marginTop: ".9rem" }}>{r.sign_rationale}</p>}</Panel>
          <Load query={report}>{(doc) => <>{doc.sections.map((s, i) => <Panel key={i} title={s.title}>{s.text?.map((t, j) => <p key={j}>{t}</p>)}
            {s.columns && s.columns.length > 0 && <div className="table-box"><table><caption className="sr">{s.title}</caption><thead><tr>{s.columns.map((c) => <th key={c}>{c}</th>)}</tr></thead><tbody>{s.rows?.map((row, j) => <tr key={j}>{row.map((cell, k) => <td key={k} style={{ whiteSpace: "pre-line" }}>{cell}</td>)}</tr>)}</tbody></table></div>}</Panel>)}</>}</Load>
          {r.status === "DRAFT" && <Panel title="CISO signature">{role !== "ciso" ? <Note kind="warn">Only the CISO can sign. Your role is {role}.</Note> : !of(r).resolved ? <Note kind="warn">The incident is not resolved, so this is an interim draft and cannot be signed. Write a new version when the incident is resolved.</Note> : again ? <Note kind="warn">Only the newest version of an unchanged incident can be signed.</Note>
            : <Form submit="Sign report" busy={sign.isPending} error={sign.error} fields={[{ name: "signer_name", label: "Your name" }, { name: "rationale", label: "Decision and follow-up", type: "long" }]} onSubmit={(body) => sign.mutate({ path: `aars/${id}/sign`, body })} />}</Panel>}
        </Page>);
    }}</Load>);
}

function List() {
  const reviews = useList<Review>("aars", true);
  const times = useGet<S["MeanTimes"]>("response-times", true);
  const incidents = useList<Incident>("incidents", true);
  const host = useHost();
  const go = useNavigate();
  const [writing, setWriting] = useState(false);
  const send = useSend<Review>("Report drafted");
  return (
    <Page title="After-action reports" intro="What happened, how fast the response was, and what to improve. Written by fixed rules from the stored facts, and signed by the CISO." actions={<button className="btn primary" onClick={() => setWriting(true)}>Write a report</button>}>
      <Panel title="Mean response times" note="Incidents with a missing time are left out and not counted as zero. The targets are synthetic samples."><Load query={times} isEmpty={(t) => t.incidents === 0} empty={<Empty title="No incidents yet" />}>{(t) => <Bars caption="Mean response times" items={TIMES.map(([id, name, how]) => ({ key: id, name: <><strong>{name}</strong> <span className="soft">{how}</span></>, value: t.mean_seconds[id] ?? 0, text: `${seconds(t.mean_seconds[id])}, ${t.counted[id]} counted, ${t.missed_target[id]} missed` }))} />}</Load></Panel>
      <Panel><Load query={reviews}>{(rows) => <Table caption="Reports" noun="report" rows={rows} id={(r) => r.aar_id} empty="No reports yet" emptyText={<button className="btn" onClick={() => setWriting(true)}>Write the first report</button>} search={(r) => `${label(of(r).incident.alert_type)} ${of(r).asset.hostname} ${r.signer_name ?? ""}`}
        filters={[{ name: "State", options: [["DRAFT", "Draft"], ["SIGNED", "Signed"]], test: (r, v) => r.status === v }, { name: "System", options: [...new Set(rows.map((r) => of(r).asset.hostname))].map((h) => [h, h]), test: (r, v) => of(r).asset.hostname === v }]}
        columns={[{ head: "Report", sort: (r) => of(r).incident.alert_type, cell: (r) => <><Link to={`/reviews/${r.aar_id}`}>{label(of(r).incident.alert_type)}</Link><small>{of(r).asset.hostname}</small></> }, { head: "Version", number: true, sort: (r) => r.version, cell: (r) => r.version }, { head: "Written", sort: (r) => r.created_at, cell: (r) => when(r.created_at) }, { head: "Recommendations", number: true, sort: (r) => of(r).recommendations.length, cell: (r) => of(r).recommendations.length }, { head: "State", sort: (r) => r.status, cell: (r) => <><State value={r.status} />{r.incident_changed && <small>Incident changed since</small>}</> }, { head: "Seal", cell: (r) => <State value={r.seal_status} /> }]} />}</Load></Panel>
      {writing && <Dialog title="Write an after-action report" onClose={() => setWriting(false)}><Load query={incidents} empty={<Empty title="No incidents received yet" />}>{(rows) => <Form submit="Write report" busy={send.isPending} error={send.error} onCancel={() => setWriting(false)} onSubmit={({ incident_id, ...body }) => send.mutate({ path: `incidents/${incident_id}/aar`, body }, { onSuccess: (r) => go(`/reviews/${r.aar_id}`) })}
        fields={[{ name: "incident_id", label: "Incident", type: "select", options: rows.map((i) => [i.incident_id, `${label(String(i.data.alert_type))} on ${host(i.asset_id)}, ${when(i.detected_at)}`]) }, { name: "notes", label: "Lessons learned", type: "long", optional: true }]} />}</Load></Dialog>}
    </Page>);
}

export default function Reviews() {
  const { id } = useParams();
  return id ? <One key={id} id={id} /> : <List />;
}
