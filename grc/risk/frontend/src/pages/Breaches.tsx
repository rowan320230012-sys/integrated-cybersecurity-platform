import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { useGet, useList, useSend } from "../lib/api";
import { REGIMES, useAssets, useHost } from "../lib/data";
import { countdown, label, when } from "../lib/format";
import type { Breach, Incident, S } from "../lib/types";
import { Dialog, Empty, Facts, Load, Note, Page, Panel, State, Tabs } from "../ui/basic";
import { Form, type Field } from "../ui/Form";
import { Table } from "../ui/Table";

type Clock = S["Clock"];
const PEOPLE: [string, string][] = [["unknown", "Not known yet"], ["unlikely", "Unlikely"], ["risk", "Risk"], ["high", "High risk"]];
const RUNS = ["RUNNING", "WARNING", "OVERDUE"];
const LAW: Field[] = [
  { name: "regimes", label: "Laws that apply", type: "checks", optional: true, options: Object.entries(REGIMES), hint: "A person decides this. The system does not decide which law applies." },
  { name: "risk_to_people", label: "Risk to the affected people", type: "select", options: PEOPLE }, { name: "national_security", label: "National security is involved", type: "yes" }, { name: "reason", label: "Reason for this assessment", type: "long" }];
const pack = ({ regimes, risk_to_people, national_security, reason, ...rest }: Record<string, any>) => ({ ...rest, assessment: { regimes, risk_to_people, national_security, reason } });

/** Counts down from the deadline that the service calculated. */
function Countdown({ clock }: { clock: Clock }) {
  const [now, setNow] = useState(Date.now);
  const runs = RUNS.includes(clock.status) && clock.deadline;
  useEffect(() => { if (!runs) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [runs]);
  if (!runs) return null;
  const left = Math.floor((new Date(clock.deadline!).getTime() - now) / 1000);
  return <span className={`clock ${left < 0 || clock.status === "WARNING" ? "bad" : ""}`}>{left < 0 ? "Late by " : ""}{countdown(left)}</span>;
}

function Case({ row, onClose }: { row: Breach; onClose: () => void }) {
  const host = useHost();
  const [mode, setMode] = useState<"" | "assess" | "close" | Clock>("");
  const send = useSend("Case updated");
  const go = (path: string, body: unknown) => send.mutate({ path: `breaches/${row.case_id}/${path}`, body }, { onSuccess: () => setMode("") });
  const back = () => { setMode(""); send.reset(); };
  const open = row.status === "OPEN";
  const form = { busy: send.isPending, error: send.error, onCancel: back };
  const late = (at: string) => typeof mode === "object" && Boolean(mode.deadline && at && new Date(`${at}Z`) > new Date(mode.deadline));
  return (
    <Dialog title={row.title} wide onClose={onClose}><div className="stack-y">
      <Facts items={[["State", <State value={row.status} />], ["System", host(row.asset_id)], ["We knew since", when(row.aware_at)], ["Risk to people", PEOPLE.find(([p]) => p === row.assessment.risk_to_people)![1]], ["Laws", row.assessment.regimes.map((r) => REGIMES[r]).join(", ") || "None chosen"]]} />
      {open && row.suggested_regimes.some((r) => !(row.assessment.regimes as string[]).includes(r)) && <Note kind="warn">The registry says this system also falls under {row.suggested_regimes.filter((r) => !(row.assessment.regimes as string[]).includes(r)).map((r) => REGIMES[r] ?? r).join(" and ")}. A person must decide if it applies.</Note>}
      {open && Object.keys(row.call_now).length > 0 && <Note>Call now: {Object.entries(row.call_now).map(([r, p]) => `${label(r)} (${p})`).join(", ")}</Note>}
      {mode === "" && <>
        <h3>Notices to send</h3>
        {row.clocks.length ? row.clocks.map((c) => <div className="duty" key={c.regime + c.duty}><div><strong>{c.to}</strong> <State value={c.status} /><p className="soft">{c.regime_name}. {c.text}</p><p className="soft">Source: {c.source}</p></div>
          <div className="right"><Countdown clock={c} /><p className="soft">{c.sent_at ? `Sent ${when(c.sent_at)}` : c.deadline ? `Until ${when(c.deadline)}` : c.status === "NO_FIXED_DEADLINE" ? "The law gives no number" : ""}</p>
            {open && !c.sent_at && !["NOT_NEEDED", "WAITING"].includes(c.status) && <button className="btn small" onClick={() => setMode(c)}>Record notice</button>}</div></div>) : <p className="soft">No law was chosen, so no clock runs.</p>}
        {open && <div className="actions"><button className="btn" onClick={() => setMode("assess")}>Change the assessment</button><button className="btn" onClick={() => setMode("close")}>Close the case</button></div>}
        <h3>What happened</h3><ol className="timeline">{row.events.map((e, i) => <li key={i}><p className="soft">{when(e.created_at)}, {e.role}</p><p><strong>{label(e.kind)}</strong> {e.duty && e.duty.split(".").map((p) => REGIMES[p] ?? label(p)).join(", ")} {String((e.data as Record<string, unknown>).reason ?? (e.data as Record<string, unknown>).reference ?? "")}</p></li>)}</ol></>}
      {mode === "assess" && <><h3>New assessment</h3><Form key="a" submit="Save assessment" {...form} fields={LAW} initial={{ ...row.assessment, reason: "" }} onSubmit={(b) => go("assessment", b)} /></>}
      {mode === "close" && <><h3>Close the case</h3><p className="soft">A closed case cannot be opened again.</p><Form key="c" submit="Close case" {...form} fields={[{ name: "reason", label: "Why can this case be closed?", type: "long" }]} onSubmit={(b) => go("close", b)} /></>}
      {typeof mode === "object" && <><h3>Record a notice to {mode.to}</h3><p className="soft">This system sends nothing. Record here what a person already sent. {mode.deadline && `Deadline: ${when(mode.deadline)}.`}</p>
        <Form key="n" submit="Record notice" {...form} onSubmit={(b) => go("notices", { regime: mode.regime, duty: mode.duty, late_reason: null, ...b })}
          fields={[{ name: "sent_at", label: "Sent at (UTC)", type: "datetime", limit: "not_future" }, { name: "reference", label: "Reference, e.g. the receipt number", type: "long" }, { name: "late_reason", label: "Why was it late?", type: "long", show: (v) => late(v.sent_at) }]} /></>}
    </div></Dialog>);
}

function Csirt() {
  const csirt = useGet<S["CsirtRead"]>("csirt");
  const [role, setRole] = useState("");
  const send = useSend("CSIRT updated");
  return (
    <Load query={csirt}>{(c) => (
      <>
        {c.gaps.length > 0 && <Note kind="warn">{c.gaps.join(". ")}</Note>}
        <Panel title="People" note={c.status}><div className="table-box"><table><caption className="sr">CSIRT people</caption><thead><tr><th>Role</th><th>Person</th><th>Contact</th><th>Backup</th><th /></tr></thead><tbody>{Object.entries(c.roles).map(([id, name]) => { const p = c.people[id] as S["CsirtAssign"] | null; return <tr key={id}><td><strong>{name as string}</strong></td><td>{p?.person ?? <State value="missing" text="Nobody" />}</td><td>{p?.contact}</td><td>{p?.backup}</td><td><button className="btn small" onClick={() => { send.reset(); setRole(id); }}>{p ? "Change" : "Assign"}</button></td></tr>; })}</tbody></table></div></Panel>
        <Panel title="Who does what" note={Object.entries(c.legend).map(([k, t]) => `${k}: ${t}`).join(". ")}><div className="table-box" tabIndex={0} role="region" aria-label="Role matrix"><table className="matrix"><caption className="sr">CSIRT role matrix</caption><thead><tr><th>Activity</th>{Object.entries(c.roles).map(([id, n]) => <th key={id}>{n as string}</th>)}</tr></thead><tbody>{c.activities.map((a) => <tr key={a.name}><td>{a.name}</td>{Object.keys(c.roles).map((id) => <td key={id}><strong title={(c.legend as Record<string, string>)[a[id]]}>{a[id]}</strong></td>)}</tr>)}</tbody></table></div></Panel>
        {role && <Dialog title={(c.roles as Record<string, string>)[role]} onClose={() => setRole("")}><Form submit="Save" busy={send.isPending} error={send.error} onCancel={() => setRole("")} initial={c.people[role] ?? {}} fields={[{ name: "person" }, { name: "contact" }, { name: "backup", label: "Backup person" }]} onSubmit={(body) => send.mutate({ path: `csirt/${role}`, method: "PUT", body }, { onSuccess: () => setRole("") })} /></Dialog>}
      </>)}</Load>);
}

function LawRules() {
  const rules = useGet<S["Rules"]>("breach-rules");
  return <Load query={rules}>{(r) => <><Note>{r.note}</Note>{r.regimes.map((g) => <Panel key={g.id} title={g.name} note={`${g.applies_note} Checked on ${g.checked_on}.`}>{g.duties.map((d) => <div className="duty" key={d.id}><div><strong>{d.to}</strong><p>{d.text}</p><p className="soft">Source: {d.source}</p></div><div className="right"><strong>{d.amount ? `${d.amount} ${label(d.unit).toLowerCase()}` : "No number in the law"}</strong></div></div>)}</Panel>)}<Panel title="Working days"><p>Weekend: {r.calendar.weekend.map(label).join(" and ")}. {r.calendar.holidays.length} holidays entered. Time zone {r.calendar.timezone}.</p><p className="soft">{r.calendar.status}. A clock changes to "Warning" {r.warn_hours} hours before its deadline: {r.warn_status}.</p></Panel></>}</Load>;
}

export default function Breaches() {
  const [params, setParams] = useSearchParams();
  const cases = useList<Breach>("breaches", true);
  const incidents = useList<Incident>("incidents", true);
  const assets = useAssets();
  const host = useHost();
  const [tab, setTab] = useState<"cases" | "csirt" | "law">("cases");
  const incident = incidents.data?.find((i) => i.incident_id === params.get("incident"));
  const [adding, setAdding] = useState(params.has("incident"));
  const send = useSend<Breach>("Breach case opened");
  const [open, setOpen] = useState("");
  const row = cases.data?.find((c) => c.case_id === open);
  const stop = () => { setAdding(false); send.reset(); if (params.size) setParams({}); };
  const first = (b: Breach) => b.clocks.filter((c) => RUNS.includes(c.status) && c.deadline).sort((x, y) => x.deadline!.localeCompare(y.deadline!))[0];
  const live = (cases.data ?? []).filter((c) => c.status === "OPEN").flatMap((c) => c.clocks.filter((k) => RUNS.includes(k.status) || k.status === "IMMEDIATE").map((k) => ({ c, k }))).sort((a, b) => (a.k.deadline ?? "").localeCompare(b.k.deadline ?? ""));
  return (
    <Page title="Breach notification tracking" intro="Clocks for the notices that the law asks for after a personal data breach." actions={<button className="btn primary" onClick={() => setAdding(true)}>Open a breach case</button>}>
      <Tabs value={tab} onChange={setTab} tabs={[["cases", "Cases"], ["csirt", "Response team"], ["law", "Deadlines in the law"]]} />
      {tab === "csirt" ? <Csirt /> : tab === "law" ? <LawRules /> : <Load query={cases}>{(rows) => (
        <>
          {live.length > 0 && <Panel title="Clocks running now">{live.map(({ c, k }) => <div className="duty" key={c.case_id + k.regime + k.duty}><div><strong>{k.to}</strong> <State value={k.status} /><p className="soft">{c.title}. {k.regime_name}</p></div><div className="right"><Countdown clock={k} /> <button className="btn small" onClick={() => setOpen(c.case_id)}>Open</button></div></div>)}</Panel>}
          <Panel><Table caption="Breach cases" noun="case" rows={rows} id={(c) => c.case_id} empty="No breach cases" emptyText="Open a case when personal data may be affected." search={(c) => `${c.title} ${host(c.asset_id)}`}
            filters={[{ name: "State", options: [["OPEN", "Open"], ["CLOSED", "Closed"]], test: (c, v) => c.status === v }, { name: "Law", options: Object.entries(REGIMES), test: (c, v) => (c.assessment.regimes as string[]).includes(v) }]}
            columns={[{ head: "Case", sort: (c) => c.title, cell: (c) => <><strong>{c.title}</strong><small>{host(c.asset_id)}</small></> }, { head: "We knew since", sort: (c) => c.aware_at, cell: (c) => when(c.aware_at) }, { head: "Laws", cell: (c) => c.assessment.regimes.map((r) => REGIMES[r]).join(", ") || "None chosen" }, { head: "Next deadline", sort: (c) => first(c)?.deadline ?? "9", cell: (c) => (first(c) ? when(first(c).deadline) : "None running") }, { head: "State", sort: (c) => c.status, cell: (c) => <State value={c.status} /> }, { head: "", cell: (c) => <button className="btn small" onClick={() => setOpen(c.case_id)}>Open</button> }]} /></Panel>
        </>)}</Load>}
      {row && <Case key={row.case_id} row={row} onClose={() => setOpen("")} />}
      {adding && <Dialog title="Open a breach case" onClose={stop}>{params.has("incident") && !incidents.data ? <Load query={incidents}>{() => null}</Load> : params.has("incident") && !incident ? <Empty title="This incident was not found" /> : (
        <><p style={{ marginBottom: "1rem" }}>{incident ? `For the incident on ${host(incident.asset_id)}, detected ${when(incident.detected_at)}.` : "The clocks start when you knew that personal data was affected."}</p>
          <Form submit="Open case" busy={send.isPending} error={send.error} onCancel={stop} initial={{ title: incident ? `${label(String(incident.data.alert_type))} on ${host(incident.asset_id)}` : "", risk_to_people: "unknown" }}
            fields={[...(incident ? [] : [{ name: "asset_id", label: "System", type: "select" as const, options: (assets.data ?? []).map((a): [string, string] => [a.asset_id, a.hostname]) }]), { name: "title", label: "Name of the case" }, { name: "aware_at", label: "We knew since (UTC)", type: "datetime", limit: "not_future" }, ...LAW]}
            onSubmit={(b) => send.mutate({ path: incident ? `incidents/${incident.incident_id}/breach-clocks` : "breaches", body: pack(b) }, { onSuccess: (c) => { stop(); setOpen(c.case_id); } })} /></>)}</Dialog>}
    </Page>);
}
