import { useState } from "react";
import { Link } from "react-router";
import { useSend } from "../lib/api";
import { useRisks } from "../lib/data";
import { day, label, money, today } from "../lib/format";
import type { Risk, Treatment } from "../lib/types";
import { Dialog, Note, State } from "./basic";
import { Form, type Field } from "./Form";

const COST: Field = { name: "cost", label: "Cost (synthetic)", type: "number", min: 0, max: 2_000_000_000 };
const WHO: Field = { name: "responsible", label: "Responsible person" };
const DUE: Field = { name: "due_date", label: "Due date", type: "date", limit: "not_past" };
const UNTIL: Field = { name: "valid_until", label: "Valid until", type: "date", limit: "not_past" };
export const STRATEGY: Record<string, { about: string; fields: Field[] }> = {
  mitigate: { about: "Reduce the risk with a safeguard.", fields: [{ name: "safeguard", label: "Safeguard to add" }, WHO, DUE, COST] },
  transfer: { about: "Share the loss with a third party.", fields: [{ name: "transfer_type", label: "Type", type: "select", options: [["cyber_insurance", "Cyber insurance"], ["outsourcing", "Outsourcing"]] }, { name: "third_party", label: "Third party" }, UNTIL, COST, { name: "coverage", label: "What they take over, and what stays with us", type: "long" }] },
  avoid: { about: "Stop the activity that causes the risk.", fields: [WHO, DUE, { name: "activity_to_stop", label: "Activity to stop", type: "long" }, { name: "business_effect", label: "Effect on the business", type: "long" }] },
  accept: { about: "Keep the risk. Only the CISO can approve this.", fields: [UNTIL, { name: "reason", label: "Why should this risk be accepted?", type: "long" }] },
};

export function NewTreatment({ risk, onClose, start = "mitigate" }: { risk?: Risk; onClose: () => void; start?: string }) {
  const [strategy, setStrategy] = useState(start);
  const risks = useRisks();
  const send = useSend(strategy === "accept" ? "Sent to the CISO for a decision" : "Treatment planned");
  const pick: Field[] = risk ? [] : [{ name: "risk_id", label: "Risk", type: "select", options: (risks.data ?? []).map((r) => [r.risk_id, r.title]) }];
  return (
    <Dialog title={risk ? `Treat: ${risk.title}` : "Plan a treatment"} onClose={onClose}>
      <div className="tabs" role="group" aria-label="Strategy">{Object.keys(STRATEGY).map((s) => <button key={s} type="button" aria-pressed={s === strategy} onClick={() => { setStrategy(s); send.reset(); }}>{label(s)}</button>)}</div>
      <p style={{ marginBottom: "1rem" }}>{STRATEGY[strategy].about}</p>
      <Form key={strategy} submit={strategy === "accept" ? "Ask the CISO" : "Plan treatment"} busy={send.isPending} error={send.error} onCancel={onClose} fields={[...pick, ...STRATEGY[strategy].fields]}
        onSubmit={({ risk_id, ...body }) => send.mutate({ path: `risks/${risk?.risk_id ?? risk_id}/treatments`, body: { strategy, ...body } }, { onSuccess: onClose })} />
      <p className="note" style={{ marginTop: "1rem" }}>A treatment does not change the risk level by itself. Assess the risk again when it is done.</p>
    </Dialog>);
}

export const nameOf = (t: Treatment) => String((t.plan as Record<string, unknown>).safeguard ?? (t.plan as Record<string, unknown>).third_party ?? (t.plan as Record<string, unknown>).activity_to_stop ?? (t.plan as Record<string, unknown>).reason ?? "");
export const isLate = (t: Treatment) => ["PLANNED", "IN_PROGRESS"].includes(t.state) && String((t.plan as Record<string, unknown>).due_date ?? "9999") < today();

const NEXT: Record<string, [string, string][]> = { PLANNED: [["IN_PROGRESS", "Start"], ["CANCELLED", "Cancel"]], IN_PROGRESS: [["COMPLETED", "Complete"], ["CANCELLED", "Cancel"]] };

export function TreatmentActions({ row }: { row: Treatment }) {
  const send = useSend("Treatment updated");
  const [sure, setSure] = useState(false);
  if (row.approval_id) return <Link className="btn small" to={`/approvals?open=${row.approval_id}`}>Open approval</Link>;
  const move = (status: string) => send.mutate({ path: `treatments/${row.treatment_id}/status`, body: { status } }, { onSuccess: () => setSure(false) });
  return (
    <div className="actions">
      {(NEXT[row.state] ?? []).map(([status, text]) => <button key={status} disabled={send.isPending} className={`btn small ${status === "CANCELLED" ? "danger" : ""}`} onClick={() => (status === "CANCELLED" ? setSure(true) : move(status))}>{text}</button>)}
      {send.error && !sure && <span className="problem">{send.error.message}</span>}
      {sure && <Dialog title="Cancel this treatment?" onClose={() => setSure(false)}>
        {send.error && <Note kind="bad">{send.error.message}</Note>}
        <p>{nameOf(row)}</p><p className="soft">A cancelled treatment cannot be started again. It stays in the history.</p>
        <div className="form-foot"><button className="btn danger" disabled={send.isPending} onClick={() => move("CANCELLED")}>Cancel treatment</button><button className="btn" onClick={() => setSure(false)}>Keep it</button></div>
      </Dialog>}
    </div>);
}

export function PlanFacts({ row }: { row: Treatment }) {
  const plan = row.plan as Record<string, string | number>;
  return <>{["responsible", "due_date", "valid_until", "cost"].filter((k) => plan[k] !== undefined && plan[k] !== null).map((k) => <small key={k}>{label(k)}: {k === "cost" ? money(Number(plan[k])) : k.includes("date") || k === "valid_until" ? day(String(plan[k])) : plan[k]}{k === "due_date" && isLate(row) && <> <State value="OVERDUE" text="Late" /></>}</small>)}</>;
}
