import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useList, useSend } from "../lib/api";
import { useAssets, useHost } from "../lib/data";
import { day, label, when } from "../lib/format";
import { useRole } from "../lib/session";
import type { Approval } from "../lib/types";
import { Dialog, Facts, Level, Load, Note, Page, Panel, State } from "../ui/basic";
import { Form } from "../ui/Form";
import { Table } from "../ui/Table";
import { NewTreatment } from "../ui/TreatmentParts";

const KIND: Record<string, string> = { risk_acceptance: "Risk acceptance", policy_exception: "Policy exception" };
const ask = (a: Approval) => a.request as Record<string, string>;
const subject = (a: Approval) => ask(a).risk_title ?? ask(a).policy;

function Force({ a }: { a: Approval }) {
  if (a.status !== "APPROVED") return <State value={a.status} />;
  return a.in_force ? <State value="APPROVED" text="In force" /> : <State value={a.seal_status === "broken" ? "broken" : "WARNING"} text={a.seal_status === "broken" ? "Seal broken" : a.seal_status === "cannot_check" ? "Seal not checked" : "Expired"} />;
}

function Decision({ a, onClose }: { a: Approval; onClose: () => void }) {
  const role = useRole();
  const host = useHost();
  const send = useSend("Decision signed");
  const levels = (a.levels ?? {}) as Record<string, string | null>;
  return (
    <Dialog title={`${KIND[a.kind]}: ${subject(a)}`} onClose={onClose}><div className="stack-y">
      {a.seal_status === "broken" && <Note kind="bad"><strong>The seal does not match.</strong> This decision was changed after it was signed, or the signing key was changed.</Note>}
      {a.seal_status === "cannot_check" && <Note kind="warn">The seal cannot be checked, because GRC_SIGNING_KEY is not set.</Note>}
      {a.level_changed && <Note kind="warn">The risk level changed after this was signed. Decide whether the acceptance still makes sense.</Note>}
      <Facts items={[["State", <Force a={a} />], ["Asset", host(a.asset_id)], ["Requested", when(a.requested_at)], ["Requested by role", a.requested_role], ["Valid until", day(ask(a).valid_until)], ...(ask(a).risk_id ? [["Risk", <Link to={`/risks/${ask(a).risk_id}`}>Open the risk</Link>] as [string, React.ReactNode]] : [])]} />
      <h3>Reason</h3><p>{ask(a).reason}</p>
      {ask(a).compensating_controls && <><h3>Controls used instead</h3><p>{ask(a).compensating_controls}</p></>}
      {a.decided_at ? <><h3>Decision</h3><p>{a.rationale}</p><Facts items={[["Signed by", a.approver_name], ["When", when(a.decided_at)], ["Seal", <span className="mono">{a.seal?.slice(0, 16)}…</span>], ...(levels.method ? [["Levels when signed", <><Level method={levels.method} value={levels.inherent} /> <Level method={levels.method} value={levels.residual} empty="Not calculated" /></>] as [string, React.ReactNode]] : [])]} /></>
        : role === "ciso" ? <><h3>Your decision</h3><p className="soft">You can decide once. The decision is sealed, so a later change can be seen.</p>
          <Form submit="Sign decision" busy={send.isPending} error={send.error} onSubmit={(body) => send.mutate({ path: `approvals/${a.approval_id}/decision`, body })}
            fields={[{ name: "decision", type: "select", options: [["APPROVED", "Approve"], ["REJECTED", "Reject"]] }, { name: "approver_name", label: "Your name" }, { name: "rationale", label: "Reason for the decision", type: "long" }]} /></>
        : <Note kind="warn">Only the CISO can decide. Your role is {role}.</Note>}
    </div></Dialog>);
}

export default function Approvals() {
  const [params, setParams] = useSearchParams();
  const approvals = useList<Approval>("approvals", true);
  const assets = useAssets();
  const host = useHost();
  const [adding, setAdding] = useState<"" | "exception" | "accept">("");
  const send = useSend("Exception sent to the CISO");
  const open = approvals.data?.find((a) => a.approval_id === params.get("open"));
  return (
    <Page title="Risk acceptance and approvals" intro="Requests that only the CISO can decide. Each decision has a name, a reason and a seal."
      actions={<><button className="btn" onClick={() => setAdding("exception")}>Request a policy exception</button><button className="btn primary" onClick={() => setAdding("accept")}>Request risk acceptance</button></>}>
      <Load query={approvals}>{(rows) => (
        <>
          {rows.length > 0 && <div className="figures">
            <div className={rows.some((a) => a.status === "PENDING_CISO_APPROVAL") ? "hot" : ""}><strong>{rows.filter((a) => a.status === "PENDING_CISO_APPROVAL").length}</strong><span>Waiting for the CISO</span></div>
            <div><strong>{rows.filter((a) => a.in_force).length}</strong><span>In force</span></div>
            <div><strong>{rows.filter((a) => a.status === "REJECTED").length}</strong><span>Rejected</span></div>
            <div><strong>{rows.filter((a) => a.status === "APPROVED" && (!a.in_force || a.level_changed)).length}</strong><span>Approved, look again</span></div></div>}
          <Panel><Table caption="Approvals" noun="request" rows={rows} id={(a) => a.approval_id} empty="No requests yet" search={(a) => `${subject(a)} ${ask(a).reason} ${a.approver_name ?? ""} ${host(a.asset_id)}`}
            filters={[{ name: "Kind", options: Object.entries(KIND), test: (a, v) => a.kind === v }, { name: "State", options: ["PENDING_CISO_APPROVAL", "APPROVED", "REJECTED"].map((s) => [s, label(s)]), test: (a, v) => a.status === v }]}
            columns={[
              { head: "Request", sort: subject, cell: (a) => <><strong>{subject(a)}</strong><small>{KIND[a.kind]}</small></> }, { head: "Asset", sort: (a) => host(a.asset_id), cell: (a) => host(a.asset_id) },
              { head: "Requested", sort: (a) => a.requested_at, cell: (a) => day(a.requested_at) }, { head: "Valid until", sort: (a) => ask(a).valid_until, cell: (a) => day(ask(a).valid_until) },
              { head: "State", sort: (a) => a.status, cell: (a) => <><Force a={a} />{a.level_changed && <small>Risk level changed since</small>}</> },
              { head: "", cell: (a) => <button className={`btn small ${a.decided_at ? "" : "primary"}`} onClick={() => setParams({ open: a.approval_id })}>{a.decided_at ? "Open" : "Review"}</button> }]} /></Panel>
        </>)}</Load>
      {params.get("open") && approvals.data && !open && <Note kind="warn">This request was not found.</Note>}
      {open && <Decision key={open.approval_id} a={open} onClose={() => setParams({})} />}
      {adding === "accept" && <NewTreatment start="accept" onClose={() => setAdding("")} />}
      {adding === "exception" && <Dialog title="Request a policy exception" onClose={() => setAdding("")}>
        <Form submit="Ask the CISO" busy={send.isPending} error={send.error} onCancel={() => setAdding("")} onSubmit={(body) => send.mutate({ path: "policy-exceptions", body }, { onSuccess: () => setAdding("") })}
          fields={[{ name: "asset_id", label: "Asset", type: "select", options: (assets.data ?? []).map((a) => [a.asset_id, a.hostname]) }, { name: "policy", label: "Policy that will not be followed" }, { name: "valid_until", label: "Valid until", type: "date", limit: "not_past" }, { name: "reason", type: "long" }, { name: "compensating_controls", label: "Controls used instead", type: "long" }]} />
      </Dialog>}
    </Page>);
}
