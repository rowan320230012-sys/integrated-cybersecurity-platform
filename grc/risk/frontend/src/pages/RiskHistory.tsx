import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useList } from "../lib/api";
import { useHost, useLevels, useRisks } from "../lib/data";
import { when } from "../lib/format";
import type { Assessment, Risk, S } from "../lib/types";
import { Dialog, Empty, Level, Load, Page, Panel, Tabs } from "../ui/basic";
import { AssessmentResult } from "../ui/Assessment";
import { LevelHistory } from "../ui/Charts";
import { Table } from "../ui/Table";
import { Timeline } from "../ui/Timeline";

function OneRisk({ risk }: { risk: Risk }) {
  const history = useList<Assessment>(`risks/${risk.risk_id}/history`, true);
  const { find, name } = useLevels();
  const [open, setOpen] = useState<Assessment | null>(null);
  return (
    <Load query={history}>{(newest) => {
      const rows = [...newest].reverse();
      const used = [...new Set(rows.map((r) => r.method))];
      return (
        <>
          {used.map((id) => { const method = find(id); return method && <Panel key={id} title={name(id)}><LevelHistory method={method} rows={rows.filter((r) => r.method === id)} /></Panel>; })}
          <div className="grid2">
            <Panel title="What happened" note="Oldest first, by the time this system recorded each event."><Timeline risk={risk.risk_id} methods={rows.map((r) => r.method)} /></Panel>
            <Panel title="Every assessment"><Table caption="Assessments" noun="assessment" rows={newest} id={(r) => r.id} empty="Not assessed yet" emptyText={<Link className="btn" to={`/assess?risk=${risk.risk_id}`}>Assess this risk</Link>}
              search={(r) => r.rationale} filters={used.length > 1 ? [{ name: "Method", options: used.map((u) => [u, name(u)]), test: (r, v) => r.method === v }] : []}
              columns={[
                { head: "When", sort: (r) => r.created_at, cell: (r) => when(r.created_at) },
                { head: "Inherent", cell: (r) => <Level method={r.method} value={r.inherent_level} /> },
                { head: "Residual", cell: (r) => <Level method={r.method} value={r.residual_level} empty="Not calculated" /> },
                { head: "By", cell: (r) => r.role },
                { head: "Steps", cell: (r) => <button className="btn small" onClick={() => setOpen(r)}>Show</button> }]} /></Panel>
          </div>
          {open && <Dialog title={`Assessment of ${when(open.created_at)}`} onClose={() => setOpen(null)}><p className="soft">{name(open.method)}, version {open.method_version}</p><p style={{ margin: ".6rem 0 1rem", overflowWrap: "anywhere" }}>{open.rationale}</p><AssessmentResult row={open} /></Dialog>}
        </>);
    }}</Load>);
}

export default function RiskHistory() {
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState<"risk" | "audit">("risk");
  const risks = useRisks();
  const audit = useList<S["AuditRead"]>(tab === "audit" ? "audit-log" : null);
  const host = useHost();
  return (
    <Page title="Risk history" intro="How each risk changed, and why. Earlier results are never changed.">
      <Tabs value={tab} onChange={setTab} tabs={[["risk", "One risk"], ["audit", "Audit log"]]} />
      {tab === "audit" ? <Panel note="Who did what, newest first. The service only adds to this log. A database administrator could still change it, so it is not tamper-evident."><Load query={audit}>{(rows) => (
        <Table caption="Audit log" noun="record" rows={rows} id={(r) => r.id} search={(r) => `${r.action} ${r.entity_id} ${r.request_id}`} filters={[
          { name: "Role", options: [...new Set(rows.map((r) => r.role))].map((r) => [r, r]), test: (r, v) => r.role === v },
          { name: "Area", options: [...new Set(rows.map((r) => r.action.split(".")[0]))].sort().map((r) => [r, r]), test: (r, v) => r.action.split(".")[0] === v }]}
          columns={[{ head: "When", sort: (r) => r.at, cell: (r) => when(r.at) }, { head: "Role", sort: (r) => r.role, cell: (r) => r.role }, { head: "Action", sort: (r) => r.action, cell: (r) => <span className="mono">{r.action}</span> }, { head: "Record", cell: (r) => <span className="mono">{r.entity_id}</span> }]} />)}</Load></Panel> : (
        <Load query={risks} empty={<Panel><Empty title="No risks yet"><Link className="btn" to="/risks?new=1">Add a risk</Link></Empty></Panel>}>{(rows) => {
          const risk = rows.find((r) => r.risk_id === params.get("risk")) ?? rows[0];
          return <><Panel className="form"><label htmlFor="which">Risk</label> <select id="which" style={{ maxWidth: 560 }} value={risk.risk_id} onChange={(e) => setParams({ risk: e.target.value })}>{rows.map((r) => <option key={r.risk_id} value={r.risk_id}>{r.title} ({host(r.asset_id)})</option>)}</select></Panel><OneRisk key={risk.risk_id} risk={risk} /></>;
        }}</Load>)}
    </Page>);
}
