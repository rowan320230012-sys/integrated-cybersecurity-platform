import { useState } from "react";
import { useGet } from "../lib/api";
import { STRIDE, useRisks } from "../lib/data";
import { label, minutes } from "../lib/format";
import type { S } from "../lib/types";
import { Dialog, Empty, Load, Page, Panel } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Table } from "../ui/Table";
import { NewRisk } from "./Risks";
import { Link } from "react-router";

export default function Threats() {
  const models = useGet<S["ThreatModel"][]>("threat-models");
  const spof = useGet<S["Spof"][]>("threat-models/spof");
  const risks = useRisks();
  const [open, setOpen] = useState<{ model: S["ThreatModel"]; category: string } | null>(null);
  const [adding, setAdding] = useState<{ asset: string; stride: string } | null>(null);
  const [text, setText] = useState("");
  const [gaps, setGaps] = useState(false);
  const on = (asset: string, category: string) => (risks.data ?? []).filter((r) => r.asset_id === asset && r.stride === category);
  const threat = open?.model.threats.find((t) => t.category === open.category);

  return (
    <Page title="STRIDE threat modeling" intro="Which kinds of threat apply to each asset, and which of them already have a risk in the register.">
      <Panel title="Threats per asset" note="The categories come from fixed STRIDE rules per element type, not from an AI model. A number is the count of risks recorded for that threat. A dash means the category does not apply to that kind of element.">
        <div className="toolbar"><label className="search"><input type="search" placeholder="Search assets" aria-label="Search assets" value={text} onChange={(e) => setText(e.target.value)} /></label>
          <label className="tick"><input type="checkbox" checked={gaps} onChange={(e) => setGaps(e.target.checked)} /> Only assets with no risk recorded</label></div>
        <Load query={models}>{(all) => {
          const rows = all.filter((m) => m.hostname.toLowerCase().includes(text.trim().toLowerCase()) && (!gaps || !(risks.data ?? []).some((r) => r.asset_id === m.asset_id)));
          if (!rows.length) return <Empty title="No match" />;
          return (
            <div className="table-box" tabIndex={0} role="region" aria-label="Threat matrix"><table className="matrix"><caption className="sr">Risks recorded per asset and STRIDE category</caption>
              <thead><tr><th>Asset</th>{STRIDE.map((s) => <th key={s}>{label(s)}</th>)}</tr></thead>
              <tbody>{rows.map((m) => <tr key={m.asset_id}><td><strong>{m.hostname}</strong><small>{label(m.element)}</small></td>
                {STRIDE.map((s) => {
                  const n = on(m.asset_id, s).length;
                  return <td key={s}>{m.threats.some((t) => t.category === s) ? <button className={`cell ${n ? "covered" : ""}`} aria-label={`${m.hostname}, ${label(s)}: ${n} risks`} onClick={() => setOpen({ model: m, category: s })}>{n}</button> : <span className="cell none" aria-label="Does not apply">–</span>}</td>;
                })}</tr>)}</tbody></table></div>);
        }}</Load>
      </Panel>
      <div className="grid2">
        <Panel title="Single points of failure"><Load query={spof} empty={<Empty title="None found" />}>{(rows) => <Bars caption="Systems affected if one stops" unit="affected" items={[...rows].sort((a, b) => b.all_affected.length - a.all_affected.length).map((s) => ({ key: s.asset_id, name: s.hostname, value: s.all_affected.length }))} />}</Load></Panel>
        <Panel title="What depends on them"><Load query={spof}>{(rows) => (
          <Table caption="Single points of failure" rows={rows} id={(s) => s.asset_id} empty="None found" columns={[
            { head: "System", sort: (s) => s.hostname, cell: (s) => <strong>{s.hostname}</strong> },
            { head: "Affected", cell: (s) => s.all_affected.join(", ") },
            { head: "Shortest MTD", number: true, sort: (s) => s.shortest_mtd_affected, cell: (s) => minutes(s.shortest_mtd_affected) }]} />)}</Load></Panel>
      </div>
      {open && threat && <Dialog title={`${label(open.category)}: ${open.model.hostname}`} onClose={() => setOpen(null)}><div className="stack-y">
        <p>{threat.question}</p>
        <h3>Risks recorded</h3>{on(open.model.asset_id, open.category).length ? <ul className="plain-list">{on(open.model.asset_id, open.category).map((r) => <li key={r.risk_id}><Link to={`/risks/${r.risk_id}`}>{r.title}</Link></li>)}</ul> : <p className="soft">None yet. This threat applies, but nobody has recorded a risk for it.</p>}
        {open.model.data_flows.length > 0 && <><h3>Data flows of this asset</h3><ul className="plain-list">{open.model.data_flows.map((f) => <li key={f.source + f.target}>{f.source} to {f.target}: {f.categories.map(label).join(", ")}</li>)}</ul></>}
        <button className="btn primary" onClick={() => { setAdding({ asset: open.model.asset_id, stride: open.category }); setOpen(null); }}>Add a risk for this threat</button></div></Dialog>}
      {adding && <NewRisk asset={adding.asset} stride={adding.stride} onClose={() => setAdding(null)} />}
    </Page>);
}
