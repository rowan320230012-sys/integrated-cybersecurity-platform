import { Link } from "react-router";
import { ArrowRight } from "lucide-react";
import { useGet, useList } from "../lib/api";
import { useAssets, useLevels, useRisks } from "../lib/data";
import { countdown, count, minutes, seconds } from "../lib/format";
import { pageOf } from "../lib/session";
import type { Breach, S, Treatment } from "../lib/types";
import { Empty, Level, Load, Page, Panel, State } from "../ui/basic";
import { Bars, LevelBars } from "../ui/Charts";
import { Table } from "../ui/Table";

const TIMES: [string, string][] = [["mttd", "Detect"], ["mttc", "Contain"], ["mttr", "Resolve"]];

export default function Overview() {
  const board = useGet<S["DashboardRead"]>("dashboard", true);
  const risks = useRisks();
  const assets = useAssets();
  const spof = useGet<S["Spof"][]>("threat-models/spof");
  const treatments = useList<Treatment>("treatments");
  const breaches = useList<Breach>("breaches", true);
  const { find, tone, name } = useLevels();
  const host = (id: string) => assets.data?.find((a) => a.asset_id === id)?.hostname ?? "";
  const next = (breaches.data ?? []).filter((b) => b.status === "OPEN").flatMap((b) => b.clocks.filter((c) => c.seconds_left != null && !c.sent_at).map((c) => ({ ...c, title: b.title })))
    .sort((a, b) => a.seconds_left! - b.seconds_left!)[0];
  const states = [...new Set((treatments.data ?? []).map((t) => t.state))].map((s) => ({ key: s, name: <State value={s} />, value: treatments.data!.filter((t) => t.state === s).length }));

  return (
    <Page title="Risk overview" intro="What needs a decision now, and where the risks stand." actions={<Link className="btn primary" to="/risks?new=1">Add a risk</Link>}>
      <Load query={board}>{(d) => {
        const waiting = d.to_do.filter((t) => t.count > 0);
        const number = (id: string) => d.to_do.find((t) => t.id === id)?.count ?? 0;
        return (
          <>
            <div className="figures">
              <Link to="/risks"><strong>{d.risks}</strong><span>Risks in the register</span></Link>
              <Link to="/risks?tab=assets"><strong>{assets.data?.length ?? "…"}</strong><span>Assets</span></Link>
              <Link to="/approvals"><strong>{number("approval")}</strong><span>Waiting for the CISO</span></Link>
              <Link to="/treatments"><strong>{treatments.data ? treatments.data.filter((t) => ["PLANNED", "IN_PROGRESS"].includes(t.state)).length : "…"}</strong><span>Open treatments</span></Link>
              <Link to="/breaches" className={next && next.seconds_left! < 86400 ? "hot" : ""}><strong>{next ? countdown(next.seconds_left!).slice(0, -3) : "None"}</strong><span>{next ? `${next.seconds_left! < 0 ? "Late: " : "Left to notify "}${next.to}` : "No breach deadline running"}</span></Link>
            </div>
            <div className="grid2 wide-left">
              <Panel title="Risks by level" note="Each method has its own scale, so methods are never added together. No overall score is made.">
                {d.methods.length ? d.methods.map((m) => <LevelBars key={m.method} count={m} method={find(m.method)} />) : <Empty title="No risk is assessed yet"><Link className="btn" to="/assess">Assess a risk</Link></Empty>}
                {d.not_assessed > 0 && <p className="note">{count(d.not_assessed, "risk")} not assessed yet.</p>}
              </Panel>
              <Panel title="Needs a person">
                {waiting.length ? <ul className="todo">{waiting.map((t) => {
                  const inside = <><b>{t.count}</b><span>{t.text}</span><ArrowRight size={16} aria-hidden /></>;
                  return <li key={t.id} className={t.urgent ? "urgent" : ""}>{t.page === "/ui/compliance" ? <a href={t.page}>{inside}</a> : <Link to={pageOf(t.page, t.id)}>{inside}</Link>}</li>;
                })}</ul> : <Empty title="Nothing is waiting" />}
              </Panel>
            </div>
          </>);
      }}</Load>
      <Panel title="Highest risks first" actions={<Link className="btn small" to="/risks">All risks</Link>} note="Sorted by the position of the residual level inside its own method.">
        <Load query={risks} empty={<Empty title="No risks yet"><Link className="btn" to="/risks?new=1">Add the first risk</Link></Empty>}>{(rows) => (
          <Table caption="Highest risks" id={(r) => r.risk_id} rows={[...rows].sort((a, b) => tone(b.method, b.residual_level) - tone(a.method, a.residual_level)).slice(0, 6)}
            columns={[
              { head: "Risk", cell: (r) => <Link to={`/risks/${r.risk_id}`}>{r.title}</Link> },
              { head: "Asset", cell: (r) => host(r.asset_id) },
              { head: "Method", cell: (r) => name(r.method) },
              { head: "Inherent", cell: (r) => <Level method={r.method} value={r.inherent_level} /> },
              { head: "Residual", cell: (r) => <Level method={r.method} value={r.residual_level} empty="Not calculated" /> },
            ]} />)}</Load>
      </Panel>
      <div className="grid2">
        <Panel title="Systems that many others need" note="If one of these stops, the systems that depend on it stop too (single points of failure).">
          <Load query={spof} empty={<Empty title="No single point of failure" />}>{(rows) => <Bars caption="Systems affected if this one stops" unit="affected" items={[...rows].sort((a, b) => b.all_affected.length - a.all_affected.length).slice(0, 6).map((s) => ({ key: s.asset_id, name: s.hostname, value: s.all_affected.length }))} />}</Load>
        </Panel>
        <Panel title="Response and treatment">
          <Load query={board}>{(d) => (
            <div className="table-box"><table><caption className="sr">Mean response times</caption><thead><tr><th>Mean time to</th><th className="num">Time</th><th className="num">Incidents counted</th><th className="num">Missed target</th></tr></thead>
              <tbody>{TIMES.map(([id, text]) => <tr key={id}><td>{text}</td><td className="num">{seconds(d.response.mean_seconds[id])}</td><td className="num">{d.response.counted[id]}</td><td className="num">{d.response.missed_target[id]}</td></tr>)}</tbody></table></div>)}</Load>
          <h3 style={{ margin: "1.1rem 0 .6rem" }}>Treatments by state</h3>
          <Load query={treatments} empty={<p className="soft">No treatment yet.</p>}>{() => <Bars caption="Treatments by state" items={states} />}</Load>
        </Panel>
      </div>
      {spof.data?.[0] && <p className="note">Shortest time the business can wait among the affected systems: {minutes(Math.min(...spof.data.map((s) => s.shortest_mtd_affected)))}.</p>}
    </Page>
  );
}
