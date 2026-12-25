import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useList } from "../lib/api";
import { useRisks } from "../lib/data";
import { day, label, money } from "../lib/format";
import type { Treatment } from "../lib/types";
import { Load, Page, Panel, State } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Table } from "../ui/Table";
import { NewTreatment, PlanFacts, STRATEGY, TreatmentActions, isLate, nameOf } from "../ui/TreatmentParts";

const STATES = ["PLANNED", "IN_PROGRESS", "COMPLETED", "CANCELLED", "PENDING_CISO_APPROVAL", "APPROVED", "REJECTED"];

export default function Treatments() {
  const [params] = useSearchParams();
  const treatments = useList<Treatment>("treatments");
  const risks = useRisks();
  const [adding, setAdding] = useState(false);
  const title = (id: string) => risks.data?.find((r) => r.risk_id === id)?.title ?? "Unknown risk";
  return (
    <Page title="Risk treatment" intro="What is being done about each risk: mitigate, transfer, avoid or accept." actions={<button className="btn primary" onClick={() => setAdding(true)}>Plan a treatment</button>}>
      <Load query={treatments}>{(rows) => {
        const open = rows.filter((r) => ["PLANNED", "IN_PROGRESS"].includes(r.state));
        const cost = (s: string) => rows.filter((r) => r.strategy === s && r.state !== "CANCELLED").reduce((sum, r) => sum + Number((r.plan as Record<string, unknown>).cost ?? 0), 0);
        return (
          <>
            {rows.length > 0 && <div className="grid2">
              <Panel title="Treatments by strategy"><Bars caption="Treatments by strategy" items={Object.keys(STRATEGY).map((s) => ({ key: s, name: label(s), value: rows.filter((r) => r.strategy === s).length }))} /></Panel>
              <Panel title="Planned cost by strategy" note="Synthetic amounts typed in the plans. Cancelled treatments are left out. Avoid and accept have no cost field."><Bars caption="Cost by strategy" items={["mitigate", "transfer"].map((s) => ({ key: s, name: label(s), value: cost(s), text: money(cost(s)) }))} /></Panel>
            </div>}
            <Panel title={rows.length ? `${open.length} open, ${open.filter(isLate).length} late` : undefined}>
              <Table caption="Treatments" noun="treatment" rows={rows} id={(t) => t.treatment_id} empty="No treatments yet" emptyText={<button className="btn" onClick={() => setAdding(true)}>Plan the first treatment</button>}
                search={(t) => `${title(t.risk_id)} ${JSON.stringify(t.plan)}`}
                filters={[
                  { name: "Strategy", options: Object.keys(STRATEGY).map((s) => [s, label(s)]), test: (t, v) => t.strategy === v },
                  { name: "State", options: STATES.map((s) => [s, label(s)]), test: (t, v) => t.state === v },
                  { name: "Due date", initial: params.get("late") ? "late" : "", options: [["late", "Late"], ["open", "Open, not late"]], test: (t, v) => (v === "late" ? isLate(t) : open.includes(t) && !isLate(t)) }]}
                columns={[
                  { head: "Risk", sort: (t) => title(t.risk_id), cell: (t) => <Link to={`/risks/${t.risk_id}`}>{title(t.risk_id)}</Link> },
                  { head: "Treatment", sort: (t) => t.strategy, cell: (t) => <><strong>{label(t.strategy)}</strong><small>{nameOf(t)}</small></> },
                  { head: "Plan", cell: (t) => <PlanFacts row={t} /> },
                  { head: "State", sort: (t) => STATES.indexOf(t.state), cell: (t) => <State value={t.state} /> },
                  { head: "Added", sort: (t) => t.created_at, cell: (t) => day(t.created_at) },
                  { head: "Next step", cell: (t) => <TreatmentActions row={t} /> }]} />
            </Panel>
          </>);
      }}</Load>
      {adding && <NewTreatment onClose={() => setAdding(false)} />}
    </Page>);
}
