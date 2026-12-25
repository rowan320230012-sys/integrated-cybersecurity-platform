import { useState } from "react";
import { Link } from "react-router";
import { Plus, Trash2 } from "lucide-react";
import { useGet, useList, useSend } from "../lib/api";
import { useLevels, useRisks } from "../lib/data";
import { count, label, money, when } from "../lib/format";
import { choice, useInputs } from "../lib/inputs";
import type { Optimization, Safeguard } from "../lib/types";
import { Dialog, Empty, Level, Load, Note, Page, Panel, Problem, State, Tabs } from "../ui/basic";
import { Bars, Meter } from "../ui/Charts";
import { Form } from "../ui/Form";
import { Table } from "../ui/Table";

type Effect = { risk: string; field: string; value: string };
type Result = {
  solver: string; rules: string; remaining_budget: number; next_step: { budget: number; reduction: number } | null;
  safeguards: { safeguard_id: string; name: string; strategy: string; cost: number; chosen: boolean; reason: string }[];
  risks: { risk_id: string; title: string; before: string; after: string; recommendation: string; chosen: string[] }[];
};

function NewSafeguard({ method: id, others, onClose }: { method: string; others: Safeguard[]; onClose: () => void }) {
  const { find, name } = useLevels();
  const method = find(id);
  const inputs = useInputs()(id).filter((i) => method?.safeguard_fields.includes(i.name) && i.values);
  const risks = (useRisks().data ?? []).filter((r) => r.method === id);
  const send = useSend("Safeguard added");
  const typed = (e: Effect) => inputs.find((i) => i.name === e.field)?.values?.find((v) => String(v) === e.value);
  const links = others.map((s): [string, string] => [s.safeguard_id, s.name]);
  return (
    <Dialog title="Add a safeguard" wide onClose={onClose}>
      <p style={{ marginBottom: "1rem" }}>{name(id)}. {risks.length ? "Estimate which values of the risk the safeguard would change." : "No risk is assessed with this method yet, so a safeguard has nothing to change."}</p>
      <Form submit="Add safeguard" busy={send.isPending} error={send.error} onCancel={onClose} initial={{ effects: [{ risk: "", field: "", value: "" }], strategy: "mitigate" }}
        onSubmit={({ effects, ...body }) => {
          const by = new Map<string, Record<string, unknown>>();
          for (const e of effects as Effect[]) by.set(e.risk, { ...by.get(e.risk), [e.field]: typed(e) });
          send.mutate({ path: "safeguards", body: { requires: [], excludes: [], ...body, method: id, effects: [...by].map(([risk_id, changes]) => ({ risk_id, changes })) } }, { onSuccess: onClose });
        }}
        fields={[
          { name: "name", label: "Safeguard" }, { name: "cost", label: "Cost (synthetic)", type: "number", min: 0, max: 10_000_000 },
          { name: "strategy", type: "select", options: [["mitigate", "Mitigate"], ["transfer", "Transfer"], ["avoid", "Avoid"]] },
          { name: "effects", label: "Expected effect", type: "custom",
            check: (rows: Effect[]) => (!rows?.length || rows.some((e) => !e.risk || !e.field || !e.value) ? "Fill in every effect, or remove the empty ones" : new Set(rows.map((e) => e.risk + e.field)).size < rows.length ? "The same value of a risk is listed twice" : undefined),
            render: (rows: Effect[] = [], set) => {
              const edit = (i: number, part: Partial<Effect>) => set(rows.map((r, j) => (i === j ? { ...r, ...part } : r)));
              return <div className="rows">{rows.map((e, i) => <div className="row effects" key={i}>
                <select aria-label="Risk" value={e.risk} onChange={(x) => edit(i, { risk: x.target.value })}><option value="">Risk</option>{risks.map((r) => <option key={r.risk_id} value={r.risk_id}>{r.title}</option>)}</select>
                <select aria-label="Value that changes" value={e.field} onChange={(x) => edit(i, { field: x.target.value, value: "" })}><option value="">What changes</option>{inputs.map((n) => <option key={n.name} value={n.name}>{label(n.name)}</option>)}</select>
                <select aria-label="New value" value={e.value} onChange={(x) => edit(i, { value: x.target.value })}><option value="">New value</option>{inputs.find((n) => n.name === e.field)?.values?.map((v) => <option key={v} value={String(v)}>{choice(method, e.field, v)}</option>)}</select>
                <button type="button" className="icon-btn" aria-label="Remove effect" onClick={() => set(rows.filter((_, j) => j !== i))}><Trash2 size={17} /></button></div>)}
                <div><button type="button" className="btn small" onClick={() => set([...rows, { risk: "", field: "", value: "" }])}><Plus size={15} aria-hidden /> Add an effect</button></div></div>;
            } },
          { name: "basis", label: "What is this estimate based on?", type: "long" },
          ...(links.length ? [{ name: "requires", label: "Works only together with", type: "checks" as const, optional: true, options: links }, { name: "excludes", label: "Cannot be combined with", type: "checks" as const, optional: true, options: links }] : []),
        ]} />
    </Dialog>);
}

function PlanView({ run }: { run: Optimization }) {
  const result = run.result as unknown as Result;
  const send = useSend("Treatments planned");
  const [starting, setStarting] = useState(false);
  const chosen = result.safeguards.filter((s) => s.chosen);
  return (
    <>
      <Panel title={`Best plan for a budget of ${money(run.budget)}`} actions={chosen.some((s) => s.strategy === "mitigate") && <button className="btn primary" onClick={() => setStarting(true)}>Start this plan</button>}
        note={`${when(run.created_at)}, by ${run.role}. ${result.solver}. Rules: ${result.rules}.`}>
        <Meter value={run.total_cost} max={run.budget} text={`${money(run.total_cost)} of ${money(run.budget)} used, ${money(result.remaining_budget)} left`} />
        <p style={{ marginTop: ".9rem" }}>Residual risk goes down by <strong>{count(run.total_reduction, "level")}</strong> in total, by estimate. {result.next_step ? `The next improvement needs a budget of ${money(result.next_step.budget)}, for ${count(result.next_step.reduction, "level")}.` : "A larger budget would not reduce risk more with these safeguards."}</p>
      </Panel>
      <div className="grid2">
        <Panel title="Safeguards"><div className="table-box"><table><caption className="sr">Safeguards in the plan</caption><thead><tr><th>Safeguard</th><th>Decision</th><th className="num">Cost</th></tr></thead><tbody>{[...result.safeguards].sort((a, b) => Number(b.chosen) - Number(a.chosen)).map((s) => <tr key={s.safeguard_id}><td><strong>{s.name}</strong><small>{label(s.strategy)}. {s.reason}</small></td><td><State value={s.chosen ? "OK" : "plain"} text={s.chosen ? "Chosen" : "Not chosen"} /></td><td className="num">{money(s.cost)}</td></tr>)}</tbody></table></div></Panel>
        <Panel title="Risks before and after" note="The level after the plan is an estimate by a person. Assess the risk again when the work is done."><div className="table-box"><table><caption className="sr">Risks before and after the plan</caption><thead><tr><th>Risk</th><th>Residual then</th><th>Expected</th></tr></thead><tbody>{result.risks.map((r) => <tr key={r.risk_id}><td><Link to={`/risks/${r.risk_id}`}>{r.title}</Link><small>{r.recommendation}</small></td><td><Level method={run.method} value={r.before} /></td><td><Level method={run.method} value={r.after} /></td></tr>)}</tbody></table></div></Panel>
      </div>
      {starting && <Dialog title="Start this plan" onClose={() => setStarting(false)}><p style={{ marginBottom: "1rem" }}>This adds a planned treatment for each risk that a chosen "Mitigate" safeguard helps. Plan transfer and avoid on the treatment page, because they need more facts.</p>
        <Form submit="Plan treatments" busy={send.isPending} error={send.error} onCancel={() => setStarting(false)} onSubmit={(body) => send.mutate({ path: `optimizations/${run.optimization_id}/treatments`, body }, { onSuccess: () => setStarting(false) })}
          fields={[{ name: "responsible", label: "Responsible person" }, { name: "due_date", label: "Due date", type: "date", limit: "not_past" }]} /></Dialog>}
    </>);
}

export default function Optimizer() {
  const safeguards = useGet<Safeguard[]>("safeguards");
  const runs = useList<Optimization>("optimizations");
  const risks = useRisks();
  const { name, methods } = useLevels();
  const [method, setMethod] = useState("");
  const [tab, setTab] = useState<"plan" | "safeguards">("plan");
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState("");
  const retire = useSend("Safeguard retired");
  const run = useSend<Optimization>("Plan calculated");
  // Start with a method that has safeguards, or at least risks.
  const id = method || safeguards.data?.[0]?.method || risks.data?.find((r) => r.method)?.method || "nist_sp_800_30";
  const mine = (safeguards.data ?? []).filter((s) => s.method === id);
  const past = (runs.data ?? []).filter((r) => r.method === id);
  const shown = past.find((r) => r.optimization_id === open) ?? past[0];
  return (
    <Page title="Budget optimization" intro="Find the safeguards that lower risk the most without going over the budget." actions={<button className="btn primary" onClick={() => setAdding(true)}><Plus size={17} aria-hidden /> Add a safeguard</button>}>
      <Panel className="form"><label htmlFor="opt-method">Method</label> <select id="opt-method" style={{ maxWidth: 420 }} value={id} onChange={(e) => { setMethod(e.target.value); setOpen(""); run.reset(); }}>{methods.map((m) => <option key={m.id} value={m.id}>{m.name} ({count((risks.data ?? []).filter((r) => r.method === m.id).length, "risk")})</option>)}</select><p className="note">Levels of two methods cannot be added, so each plan covers one method.</p></Panel>
      <Tabs value={tab} onChange={setTab} tabs={[["plan", "Plan"], ["safeguards", `Safeguards (${mine.length})`]]} />
      <Load query={safeguards}>{() => tab === "safeguards" ? (
        <>
          {mine.length > 0 && <Panel title="Expected reduction of each safeguard alone, in levels" note="Counting levels is our own choice (Q16): one level at the top counts the same as one at the bottom."><Bars caption="Reduction per safeguard" items={mine.map((s) => ({ key: s.safeguard_id, name: s.name, value: s.reduction, text: `${count(s.reduction, "level")} for ${money(s.cost)}` }))} /></Panel>}
          {retire.error && <Problem error={retire.error} />}
          <Panel><Table caption="Safeguards" noun="safeguard" rows={mine} id={(s) => s.safeguard_id} empty="No safeguards for this method" emptyText={<button className="btn" onClick={() => setAdding(true)}>Add the first safeguard</button>} search={(s) => `${s.name} ${s.basis}`}
            filters={[{ name: "Strategy", options: ["mitigate", "transfer", "avoid"].map((s) => [s, label(s)]), test: (s, v) => s.strategy === v }]}
            columns={[{ head: "Safeguard", sort: (s) => s.name, cell: (s) => <><strong>{s.name}</strong><small>{label(s.strategy)}. {s.basis}</small></> }, { head: "Cost", number: true, sort: (s) => s.cost, cell: (s) => money(s.cost) },
              { head: "Expected effect", cell: (s) => s.effects.map((e) => <div key={e.risk_id}>{e.risk_title}: <Level method={s.method} value={e.before} /> to <Level method={s.method} value={e.after} /></div>) },
              { head: "", cell: (s) => <button className="btn small" disabled={retire.isPending} onClick={() => retire.mutate({ path: `safeguards/${s.safeguard_id}/retire` })}>Retire</button> }]} /></Panel>
        </>) : (
        <>
          <Panel title="Calculate a plan">{mine.length ? <Form key={id} submit="Find the best plan" busy={run.isPending} error={run.error} fields={[{ name: "budget", label: "Budget (synthetic)", type: "number", min: 0, max: 1_000_000_000 }]} onSubmit={(body) => run.mutate({ path: "treatments/optimize", body: { method: id, ...body } }, { onSuccess: (r) => setOpen(r.optimization_id) })} /> : <Empty title="Add safeguards first"><button className="btn" onClick={() => setAdding(true)}>Add a safeguard</button></Empty>}</Panel>
          {past.length > 1 && <Panel title="Earlier plans" note="Reduction that each budget reached, newest first. Older plans used the risks and safeguards of that moment."><Bars caption="Reduction per budget" items={past.slice(0, 8).map((r) => ({ key: r.optimization_id, tone: r === shown ? "main" : "muted", name: <button className="btn small" aria-pressed={r === shown} onClick={() => setOpen(r.optimization_id)}>Budget {money(r.budget)}</button>, value: r.total_reduction, text: count(r.total_reduction, "level") }))} /></Panel>}
          <Load query={runs}>{() => shown ? <PlanView key={shown.optimization_id} run={shown} /> : <Note>No plan was calculated for {name(id)} yet.</Note>}</Load>
        </>)}</Load>
      {adding && <NewSafeguard method={id} others={mine} onClose={() => setAdding(false)} />}
    </Page>);
}
