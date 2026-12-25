import { useState } from "react";
import { useGet, useList, useSend } from "../lib/api";
import { minutes, when } from "../lib/format";
import type { Bia, S } from "../lib/types";
import { Dialog, Load, Note, Page, Panel, State } from "../ui/basic";
import { RecoveryBar, RecoveryLegend } from "../ui/Charts";
import { Form, type Values } from "../ui/Form";
import { Table } from "../ui/Table";

const MAX = 5_256_000;
const NAMES: [string, string, string][] = [
  ["mtd_minutes", "MTD, maximum tolerable downtime (minutes)", "The longest the business can wait"],
  ["rto_minutes", "RTO, recovery time objective (minutes)", "Time to restore the system"],
  ["wrt_minutes", "WRT, work recovery time (minutes)", "Time to check data and resume work"],
  ["rpo_minutes", "RPO, recovery point objective (minutes)", "How much data may be lost. Not part of the MTD rule"],
];
/** The two inputs of the rule, or nothing while a field is empty or wrong. */
const timesOf = (v: Values) => {
  const [mtd, rto, wrt] = ["mtd_minutes", "rto_minutes", "wrt_minutes"].map((k) => (/^\d+$/.test(String(v[k] ?? "").trim()) ? Number(v[k]) : null));
  return mtd && rto && wrt !== null ? { mtd, rto, wrt } : null;
};

function AssessBia({ row, onClose }: { row: Bia; onClose: () => void }) {
  const history = useList<S["BiaRead"]>(`bia/${row.asset_id}/history`);
  const send = useSend("Recovery times saved");
  return (
    <Dialog title={`Recovery times: ${row.hostname}`} wide onClose={onClose}>
      <Form submit="Save recovery times" busy={send.isPending} error={send.error} onCancel={onClose} initial={{ ...row.times }}
        fields={[...NAMES.map(([name, label, hint]) => ({ name, label, hint, type: "number" as const, min: name.startsWith("mtd") || name.startsWith("rto") ? 1 : 0, max: MAX })), { name: "rationale", label: "Reason for these times", type: "long" }]}
        onSubmit={(body) => send.mutate({ path: "bia/assess", body: { asset_id: row.asset_id, ...body } }, { onSuccess: onClose })}>
        {(v) => { const t = timesOf(v); return t && <div style={{ marginTop: "1rem" }}><RecoveryBar {...t} /><Note kind={t.rto + t.wrt <= t.mtd ? "good" : "bad"}>RTO + WRT = {minutes(t.rto + t.wrt)}, MTD = {minutes(t.mtd)}. {t.rto + t.wrt <= t.mtd ? `${minutes(t.mtd - t.rto - t.wrt)} to spare.` : "This breaks the rule RTO + WRT ≤ MTD, so the service will refuse it."}</Note></div>; }}
      </Form>
      <h3 style={{ margin: "1.5rem 0 .6rem" }}>Earlier assessments</h3>
      <Load query={history} empty={<p className="soft">None. The times come from the asset registry.</p>}>{(rows) => <ul className="plain-list">{rows.map((h) => <li key={h.id}>{when(h.created_at)}: MTD {minutes(h.mtd_minutes)}, RTO {minutes(h.rto_minutes)}, WRT {minutes(h.wrt_minutes)}, RPO {minutes(h.rpo_minutes)}. <span className="soft">{h.rationale}</span></li>)}</ul>}</Load>
    </Dialog>);
}

export default function BiaPage() {
  const bia = useGet<Bia[]>("bia");
  const [open, setOpen] = useState<Bia | null>(null);
  const spare = (b: Bia) => b.times.mtd_minutes - b.times.rto_minutes - b.times.wrt_minutes;
  return (
    <Page title="Business impact analysis" intro="How long each system may be down, and whether restore and resume fit in that time. The rule is RTO + WRT ≤ MTD.">
      <Load query={bia}>{(rows) => (
        <>
          <div className="figures"><div><strong>{rows.length}</strong><span>Systems</span></div><div className={rows.some((r) => spare(r) < 0) ? "hot" : ""}><strong>{rows.filter((r) => spare(r) < 0).length}</strong><span>Break the MTD rule</span></div><div><strong>{rows.filter((r) => r.source === "assessment").length}</strong><span>Assessed here</span></div><div><strong>{minutes(Math.min(...rows.map((r) => r.times.mtd_minutes)))}</strong><span>Shortest MTD</span></div></div>
          <Panel note="Each bar has its own scale, so compare a bar with its own MTD line and not with another row.">
            <RecoveryLegend />
            <div style={{ height: "1rem" }} />
            <Table caption="Recovery times" noun="system" rows={rows} id={(b) => b.asset_id} search={(b) => b.hostname}
              filters={[{ name: "Source", options: [["registry", "Asset registry"], ["assessment", "Assessed here"]], test: (b, v) => b.source === v }, { name: "Rule", options: [["ok", "Fits in MTD"], ["bad", "Breaks the rule"]], test: (b, v) => (spare(b) >= 0) === (v === "ok") }]}
              columns={[
                { head: "System", sort: (b) => b.hostname, cell: (b) => <><strong>{b.hostname}</strong><small>{b.source === "registry" ? "From the asset registry" : "Assessed here"}</small></> },
                { head: "RTO + WRT against MTD", cell: (b) => <RecoveryBar rto={b.times.rto_minutes} wrt={b.times.wrt_minutes} mtd={b.times.mtd_minutes} /> },
                { head: "RTO", number: true, sort: (b) => b.times.rto_minutes, cell: (b) => minutes(b.times.rto_minutes) }, { head: "WRT", number: true, sort: (b) => b.times.wrt_minutes, cell: (b) => minutes(b.times.wrt_minutes) },
                { head: "MTD", number: true, sort: (b) => b.times.mtd_minutes, cell: (b) => minutes(b.times.mtd_minutes) }, { head: "RPO", number: true, sort: (b) => b.times.rpo_minutes, cell: (b) => minutes(b.times.rpo_minutes) },
                { head: "Rule", sort: spare, cell: (b) => <State value={spare(b) >= 0 ? "OK" : "broken"} text={spare(b) >= 0 ? "Fits" : "Too slow"} /> },
                { head: "", cell: (b) => <button className="btn small" onClick={() => setOpen(b)}>Assess</button> }]} />
          </Panel>
        </>)}</Load>
      {open && <AssessBia row={open} onClose={() => setOpen(null)} />}
    </Page>);
}
