import { useState } from "react";
import { CheckCircle2, CircleAlert, CircleX, Plus, Trash2 } from "lucide-react";
import { useGet, useList, useSend } from "../lib/api";
import { useAssets, useHost } from "../lib/data";
import { day, label, minutes, money, when } from "../lib/format";
import type { Bia, Plan, S } from "../lib/types";
import { Dialog, Empty, Load, Note, Page, Panel, State, Tabs } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Form, type Field } from "../ui/Form";
import { Table } from "../ui/Table";

interface Rules { documents: Record<string, string>; sites: Record<string, { cost: string; setup: string; text: string }>; sites_note: string; tiers: Record<string, string> }
type StepText = { name: string; phase: string; minutes: string; responsible: string };
type SiteText = { site_type: string; provider: string; ready_minutes: string; data_loss_minutes: string; yearly_cost: string };
const MAX = 5_256_000;
const whole = (t: string, min: number, max = MAX) => /^\d+$/.test(t.trim()) && Number(t) >= min && Number(t) <= max;

/** A small table of inputs, for lists inside a form. */
function Rows<T extends Record<string, string>>({ rows, set, kind, columns, blank, add }: { rows: T[]; set: (rows: T[]) => void; kind: string; blank: T; add: string; columns: [keyof T & string, string, [string, string][]?][] }) {
  const edit = (i: number, key: string, value: string) => set(rows.map((r, j) => (i === j ? { ...r, [key]: value } : r)));
  return (
    <div className="rows"><div className={`row row-head ${kind}`} aria-hidden>{columns.map(([k, t]) => <span key={k}>{t}</span>)}</div>
      {rows.map((r, i) => <div className={`row ${kind}`} key={i}>{columns.map(([k, t, options]) => options
        ? <select key={k} aria-label={`${t}, line ${i + 1}`} value={r[k]} onChange={(e) => edit(i, k, e.target.value)}><option value="">{t}</option>{options.map(([v, x]) => <option key={v} value={v}>{x}</option>)}</select>
        : <input key={k} aria-label={`${t}, line ${i + 1}`} placeholder={t} value={r[k]} onChange={(e) => edit(i, k, e.target.value)} />)}
        <button type="button" className="icon-btn" aria-label={`Remove line ${i + 1}`} onClick={() => set(rows.filter((_, j) => j !== i))}><Trash2 size={17} /></button></div>)}
      <div><button type="button" className="btn small" onClick={() => set([...rows, { ...blank }])}><Plus size={15} aria-hidden /> {add}</button></div></div>);
}

function PlanChecks({ plan }: { plan: Plan }) {
  return <ul className="checks">{plan.result.checks.map((c) => <li key={c.id}>{c.passed ? <CheckCircle2 size={17} color="var(--good)" aria-label="Passed" /> : c.kind === "rule" ? <CircleX size={17} color="var(--bad)" aria-label="Rule broken" /> : <CircleAlert size={17} color="var(--warn)" aria-label="Advice" />}<span>{c.text}</span></li>)}</ul>;
}

function PlanForm({ rules, old, onClose }: { rules: Rules; old?: Plan; onClose: () => void }) {
  const assets = useAssets();
  const bia = useGet<Bia[]>("bia");
  const send = useSend("Recovery plan saved");
  const step: StepText = { name: "", phase: "restore", minutes: "", responsible: "" };
  const test = old?.plan.last_test;
  const tested = (v: Record<string, any>) => Boolean(v.tested);
  const fields: Field[] = [
    { name: "asset_id", label: "System", type: "select", options: (assets.data ?? []).map((a) => [a.asset_id, a.hostname]) },
    { name: "owner", label: "Plan owner" },
    { name: "backup_interval_minutes", label: "Minutes between two backups", type: "number", min: 0, max: MAX, hint: "0 means copied all the time" },
    { name: "steps", label: "Steps, done one after another", type: "custom", hint: "Restore steps count for RTO. Resume steps count for WRT.",
      check: (rows: StepText[]) => (!rows?.length ? "Add at least one step" : rows.some((s) => !s.name.trim() || !s.phase || !s.responsible.trim() || !whole(s.minutes, 1)) ? "Fill in every step. Minutes are a whole number from 1" : undefined),
      render: (rows: StepText[] = [], set) => <Rows rows={rows} set={set} kind="steps" blank={step} add="Add a step" columns={[["name", "Step"], ["phase", "Phase", [["restore", "Restore"], ["resume", "Resume"]]], ["minutes", "Minutes"], ["responsible", "Responsible"]]} /> },
    { name: "documents", label: "Documents that exist", type: "checks", optional: true, options: Object.entries(rules.documents) },
    { name: "tested", label: "This plan was tested", type: "yes" },
    { name: "tested_on", label: "Test date", type: "date", limit: "not_future", show: tested }, { name: "passed", label: "The test passed", type: "yes", show: tested },
    { name: "restore_minutes", label: "Measured restore (minutes)", type: "number", min: 1, max: MAX, show: tested }, { name: "resume_minutes", label: "Measured resume (minutes)", type: "number", min: 0, max: MAX, show: tested },
  ];
  return (
    <Dialog title={old ? "New version of the recovery plan" : "Write a recovery plan"} wide onClose={onClose}>
      <Load query={assets}>{() => (
        <Form submit="Save plan" busy={send.isPending} error={send.error} onCancel={onClose} fields={fields}
          initial={old ? { ...old.plan, asset_id: old.asset_id, steps: old.plan.steps.map((s) => ({ ...s, minutes: String(s.minutes) })), tested: Boolean(test), ...test } : { steps: [step] }}
          onSubmit={({ tested, tested_on, passed, restore_minutes, resume_minutes, ...body }) => send.mutate({ path: "recovery-plans", body: { ...body, steps: (body.steps as StepText[]).map((s) => ({ ...s, minutes: Number(s.minutes) })), last_test: tested ? { tested_on, passed, restore_minutes, resume_minutes } : null } }, { onSuccess: onClose })}>
          {(v) => { const t = bia.data?.find((b) => b.asset_id === v.asset_id)?.times; const sum = (p: string) => (v.steps as StepText[] ?? []).filter((s) => s.phase === p && whole(s.minutes, 1)).reduce((n, s) => n + Number(s.minutes), 0);
            return t && <Note kind={sum("restore") <= t.rto_minutes && sum("resume") <= t.wrt_minutes ? "info" : "warn"}>Restore {minutes(sum("restore"))} of RTO {minutes(t.rto_minutes)}. Resume {minutes(sum("resume"))} of WRT {minutes(t.wrt_minutes)}. RPO {minutes(t.rpo_minutes)}.</Note>; }}
        </Form>)}</Load>
    </Dialog>);
}

function Plans({ rules }: { rules: Rules }) {
  const plans = useGet<Plan[]>("recovery-plans");
  const assets = useAssets();
  const host = useHost();
  const [form, setForm] = useState<{ old?: Plan } | null>(null);
  const [open, setOpen] = useState<Plan | null>(null);
  const without = (assets.data ?? []).filter((a) => !plans.data?.some((p) => p.asset_id === a.asset_id));
  return (
    <>
      <Load query={plans}>{(rows) => (
        <>
          <Panel title="Newest plan of each system" actions={<button className="btn primary" onClick={() => setForm({})}>Write a plan</button>}>
            <Table caption="Recovery plans" noun="plan" rows={rows} id={(p) => p.id} empty="No recovery plans yet" search={(p) => `${host(p.asset_id)} ${p.plan.owner}`}
              filters={[{ name: "Result", options: ["VALID", "VALID_WITH_GAPS", "INVALID"].map((s) => [s, label(s)]), test: (p, v) => p.result.status === v }]}
              columns={[{ head: "System", sort: (p) => host(p.asset_id), cell: (p) => <><strong>{host(p.asset_id)}</strong><small>{p.plan.owner}</small></> }, { head: "Restore", number: true, sort: (p) => p.result.restore_minutes, cell: (p) => minutes(p.result.restore_minutes) }, { head: "Resume", number: true, sort: (p) => p.result.resume_minutes, cell: (p) => minutes(p.result.resume_minutes) },
                { head: "Last test", sort: (p) => p.plan.last_test?.tested_on ?? "", cell: (p) => p.plan.last_test ? `${p.plan.last_test.tested_on}, ${p.plan.last_test.passed ? "passed" : "failed"}` : "Never" }, { head: "Result", sort: (p) => p.result.status, cell: (p) => <State value={p.result.status} /> },
                { head: "", cell: (p) => <div className="actions"><button className="btn small" onClick={() => setOpen(p)}>Open</button><button className="btn small" onClick={() => setForm({ old: p })}>New version</button></div> }]} />
          </Panel>
          {without.length > 0 && <Panel title={`Systems without a plan (${without.length})`}><p>{without.map((a) => a.hostname).join(", ")}</p></Panel>}
        </>)}</Load>
      {form && <PlanForm rules={rules} old={form.old} onClose={() => setForm(null)} />}
      {open && <Dialog title={`Recovery plan: ${host(open.asset_id)}`} wide onClose={() => setOpen(null)}><div className="stack-y"><p><State value={open.result.status} /> Written {when(open.created_at)}. Checked now against today's recovery times.</p><PlanChecks plan={open} />
        <h3>Steps</h3><ol className="plain-list">{open.plan.steps.map((s, i) => <li key={i}>{s.name}: {minutes(s.minutes)}, {s.responsible} <span className="soft">({s.phase})</span></li>)}</ol></div></Dialog>}
    </>);
}

function Services({ rules }: { rules: Rules }) {
  const services = useGet<S["ServiceRead"][]>("business-services");
  const critical = useGet<S["AssetCriticality"][]>("criticality");
  const assets = useAssets();
  const send = useSend("Business service added");
  const retire = useSend("Business service retired");
  const [adding, setAdding] = useState(false);
  const tiers = Object.entries(rules.tiers).map(([v, t]): [string, string] => [v, `${v}, ${t}`]);
  const raised = (critical.data ?? []).filter((c) => c.effective_tier !== c.registry_tier);
  return (
    <>
      <Panel title="Business services" actions={<button className="btn primary" onClick={() => setAdding(true)}>Add a service</button>} note="The check covers the chosen systems and everything they depend on.">
        <Load query={services}>{(rows) => <Table caption="Business services" noun="service" rows={rows} id={(s) => s.service_id} empty="No business services yet" search={(s) => `${s.name} ${s.owner}`}
          filters={[{ name: "Tier", options: tiers, test: (s, v) => s.criticality_tier === Number(v) }, { name: "Result", options: [["OK", "OK"], ["GAPS", "Gaps"]], test: (s, v) => s.status === v }]}
          columns={[{ head: "Service", sort: (s) => s.name, cell: (s) => <><strong>{s.name}</strong><small>{s.owner}</small></> }, { head: "Tier", sort: (s) => s.criticality_tier, cell: (s) => `${s.criticality_tier}, ${rules.tiers[s.criticality_tier]}` }, { head: "MTD", number: true, sort: (s) => s.mtd_minutes, cell: (s) => minutes(s.mtd_minutes) },
            { head: "Systems", cell: (s) => s.assets.map((a) => <div key={a.asset_id}>{a.hostname}{!a.direct && " (indirect)"}: {minutes(a.recovery_minutes)}{a.problems.map((p) => <small key={p} className="problem">{p}</small>)}</div>) }, { head: "Result", cell: (s) => <State value={s.status} /> },
            { head: "", cell: (s) => s.retired ? <State value="Retired" /> : <button className="btn small" disabled={retire.isPending} onClick={() => retire.mutate({ path: `business-services/${s.service_id}/retire` })}>Retire</button> }]} />}</Load>
        {retire.error && <Note kind="bad">{retire.error.message}</Note>}
      </Panel>
      <Panel title="Systems whose tier is raised"><Load query={critical}>{() => raised.length ? <ul className="plain-list">{raised.map((c) => <li key={c.asset_id}><strong>{c.hostname}</strong>: tier {c.registry_tier} in the registry, tier {c.effective_tier} in effect, because of {c.raised_by.join(", ")}</li>)}</ul> : <p className="soft">None. Every system already has at least the tier of what depends on it.</p>}</Load></Panel>
      {adding && <Dialog title="Add a business service" onClose={() => setAdding(false)}><Load query={assets}>{(rows) => <Form submit="Add service" busy={send.isPending} error={send.error} onCancel={() => setAdding(false)} onSubmit={(b) => send.mutate({ path: "business-services", body: { ...b, criticality_tier: Number(b.criticality_tier) } }, { onSuccess: () => setAdding(false) })}
        fields={[{ name: "name", label: "Service" }, { name: "owner" }, { name: "criticality_tier", label: "Criticality tier", type: "select", options: tiers }, { name: "mtd_minutes", label: "MTD (minutes)", type: "number", min: 1, max: MAX }, { name: "asset_ids", label: "Systems it uses directly", type: "checks", options: rows.map((a) => [a.asset_id, a.hostname]) }, { name: "rationale", label: "Reason for the tier and MTD", type: "long" }]} />}</Load></Dialog>}
    </>);
}

function Sites({ rules }: { rules: Rules }) {
  const list = useList<S["SiteRead"]>("recovery/recommendations");
  const assets = useAssets();
  const host = useHost();
  const send = useSend("Recommendation saved");
  const blank: SiteText = { site_type: "", provider: "", ready_minutes: "", data_loss_minutes: "", yearly_cost: "" };
  const types = Object.keys(rules.sites).map((s): [string, string] => [s, label(s)]);
  return (
    <>
      <Panel title="Compare alternate sites" note={rules.sites_note}><Load query={assets}>{(rows) => <Form submit="Recommend a site" busy={send.isPending} error={send.error} initial={{ options: [blank, blank] }}
        onSubmit={(b) => send.mutate({ path: "recovery/recommend", body: { ...b, options: (b.options as SiteText[]).map((o) => ({ ...o, ready_minutes: Number(o.ready_minutes), data_loss_minutes: Number(o.data_loss_minutes), yearly_cost: Number(o.yearly_cost) })) } })}
        fields={[{ name: "asset_id", label: "System", type: "select", options: rows.map((a) => [a.asset_id, a.hostname]) }, { name: "budget", label: "Yearly budget (synthetic)", type: "number", min: 0, max: 1_000_000_000 },
          { name: "options", label: "Offers to compare", type: "custom", check: (o: SiteText[]) => (!o?.length ? "Add at least one offer" : o.length > 20 ? "Use 20 offers or fewer" : o.some((x) => !x.site_type || !x.provider.trim() || !whole(x.ready_minutes, 0) || !whole(x.data_loss_minutes, 0) || !whole(x.yearly_cost, 0, 1e9)) ? "Fill in every offer with whole numbers, or remove the empty lines" : undefined),
            render: (o: SiteText[] = [], set) => <Rows rows={o} set={set} kind="sites" blank={blank} add="Add an offer" columns={[["site_type", "Type", types], ["provider", "Provider"], ["ready_minutes", "Ready (min)"], ["data_loss_minutes", "Data loss (min)"], ["yearly_cost", "Yearly cost"]]} /> }]} />}</Load>
        <details style={{ marginTop: "1rem" }}><summary>What do the site types mean?</summary><ul className="plain-list">{Object.entries(rules.sites).map(([k, s]) => <li key={k}><strong>{label(k)}</strong>: {s.text}. Cost: {s.cost}. Setup: {s.setup}.</li>)}</ul></details></Panel>
      <Load query={list} empty={<Panel><Empty title="No recommendation yet" /></Panel>}>{(rows) => <>{rows.slice(0, 5).map((r) => <Panel key={r.id} title={`${host(r.asset_id)}: ${r.result.recommended ? label(r.result.recommended) : "no site fits"}`} note={`${when(r.created_at)}. RTO ${minutes(r.times.rto_minutes)}, RPO ${minutes(r.times.rpo_minutes)}, budget ${money(r.budget)}.`}>
        <p style={{ marginBottom: ".8rem" }}>{r.result.text}</p>
        <Bars caption="Yearly cost of each offer" items={r.result.options.map((o, i) => ({ key: String(i), tone: o.chosen ? "main" : "muted", name: <><strong>{label(o.option.site_type)}</strong> {o.option.provider} {o.chosen ? <State value="OK" text="Recommended" /> : <span className="soft">{o.feasible ? "Fits, but not chosen. " : ""}{o.reasons.join(" ")}</span>}</>, value: o.option.yearly_cost, text: `${money(o.option.yearly_cost)} a year` }))} /></Panel>)}</>}</Load>
    </>);
}

export default function Recovery() {
  const rules = useGet<Rules>("recovery/rules");
  const [tab, setTab] = useState<"plans" | "services" | "sites">("plans");
  return (
    <Page title="Recovery planning" intro="Recovery plans, the business services they protect, and alternate sites." actions={<><a className="btn" href="/api/v1/reports/continuity.pdf">Continuity report (PDF)</a><a className="btn" href="/api/v1/reports/continuity.json" download={`continuity-${day(new Date().toISOString())}.json`}>JSON</a></>}>
      <Tabs value={tab} onChange={setTab} tabs={[["plans", "Recovery plans"], ["services", "Business services"], ["sites", "Alternate sites"]]} />
      <Load query={rules}>{(r) => (tab === "plans" ? <Plans rules={r} /> : tab === "services" ? <Services rules={r} /> : <Sites rules={r} />)}</Load>
    </Page>);
}
