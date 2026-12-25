import { useState } from "react";
import { useGet, useSend } from "../lib/api";
import { useAssets, useHost } from "../lib/data";
import { day, label, minutes } from "../lib/format";
import type { S, Vendor } from "../lib/types";
import { Dialog, Facts, Load, Note, Page, Panel, State } from "../ui/basic";
import { Bars } from "../ui/Charts";
import { Form, type Field, type Values } from "../ui/Form";
import { Table } from "../ui/Table";

const MAX = 5_256_000;
const both = (v: Values, other: string) => (!String(v[other] ?? "").trim() ? undefined : "Uptime needs both a percentage and a period");
const TERMS: Field[] = [
  { name: "valid_from", label: "In force from", type: "date" },
  { name: "valid_until", label: "In force until", type: "date", check: (x, v) => (x && v.valid_from && x < v.valid_from ? "This is before the start date" : undefined) },
  { name: "uptime_percent", label: "Promised uptime (%)", type: "text", optional: true, check: (x, v) => { const t = String(x ?? "").trim(); return !t ? both(v, "uptime_period") : !/^\d{1,3}(\.\d{1,4})?$/.test(t) || Number(t) <= 0 || Number(t) > 100 ? "Enter a percentage above 0 and up to 100, with at most 4 decimals" : undefined; } },
  { name: "uptime_period", label: "Measured per", type: "select", optional: true, options: [["month", "Month"], ["quarter", "Quarter"], ["year", "Year"]], check: (x, v) => (x ? undefined : both(v, "uptime_percent")) },
  { name: "resolution_minutes", label: "Restore the service within (minutes)", type: "number", optional: true, min: 1, max: MAX },
  { name: "breach_notice_minutes", label: "Report a data breach within (minutes)", type: "number", optional: true, min: 1, max: MAX, hint: "24 hours is 1440 minutes" },
];

function SlaForm({ vendor, onClose }: { vendor: Vendor; onClose: () => void }) {
  const send = useSend("SLA checked and saved");
  const isText = (v: Values) => v.how === "text";
  return (
    <Form submit="Check this SLA" busy={send.isPending} error={send.error} onCancel={onClose} initial={{ how: "text" }}
      fields={[...TERMS, { name: "how", label: "Contract text", type: "select", options: [["text", "Paste the text"], ["file", "Upload a file"]] },
        { name: "source_name", label: "Name of the document", show: isText }, { name: "text", label: "Text of the contract", type: "long", maxLength: 200_000, show: isText, check: (x) => (x && String(x).trim().length < 20 ? "Paste at least 20 characters" : undefined) },
        { name: "file", label: "File (.txt, or .pdf with real text)", type: "custom", show: (v) => v.how === "file", check: (f: File | undefined) => (!f ? "Choose a file" : !/\.(txt|pdf)$/i.test(f.name) ? "Use a .txt or .pdf file" : undefined), render: (_f, set) => <input type="file" accept=".txt,.pdf" aria-label="Contract file" onChange={(e) => set(e.target.files?.[0])} /> }]}
      onSubmit={({ how, source_name, text, file, ...terms }) => {
        let body: unknown = { source_name, text, terms };
        if (how === "file") { const form = new FormData(); form.append("file", file as File); form.append("terms", JSON.stringify(terms)); body = form; }
        send.mutate({ path: `vendors/${vendor.vendor_id}/sla${how === "file" ? "/file" : ""}`, body }, { onSuccess: onClose });
      }} />);
}

function VendorView({ vendor, onClose }: { vendor: Vendor; onClose: () => void }) {
  const host = useHost();
  const [mode, setMode] = useState<"" | "sla" | "measure">("");
  const send = useSend("Measurement saved");
  const retire = useSend("Vendor retired");
  const sla = vendor.sla;
  return (
    <Dialog title={vendor.name} wide onClose={onClose}><div className="stack-y">
      {retire.error && <Note kind="bad">{retire.error.message}</Note>}
      <Facts items={[["State", <State value={vendor.status} />], ["Service", vendor.service], ["Contact", vendor.contact], ["Systems", vendor.asset_ids.map(host).join(", ")]]} />
      {!mode && !vendor.retired && <div className="actions"><button className="btn primary" onClick={() => setMode("sla")}>{sla ? "Check a new SLA" : "Add the SLA"}</button><button className="btn" onClick={() => setMode("measure")}>Record downtime</button><button className="btn danger" disabled={retire.isPending} onClick={() => retire.mutate({ path: `vendors/${vendor.vendor_id}/retire` }, { onSuccess: onClose })}>Retire vendor</button></div>}
      {mode === "sla" && <><h3>Terms of the SLA</h3><p className="soft">Leave a field empty if the contract does not say it.</p><SlaForm vendor={vendor} onClose={() => setMode("")} /></>}
      {mode === "measure" && <Form submit="Save measurement" busy={send.isPending} error={send.error} onCancel={() => setMode("")} onSubmit={(body) => send.mutate({ path: `vendors/${vendor.vendor_id}/measurements`, body }, { onSuccess: () => setMode("") })}
        fields={[{ name: "period_start", label: "First day", type: "date", limit: "not_future" }, { name: "period_end", label: "Last day", type: "date", limit: "not_future", check: (x, v) => (x && v.period_start && x < v.period_start ? "This is before the first day" : undefined) }, { name: "downtime_minutes", label: "Downtime (minutes)", type: "number", min: 0, max: MAX }]} />}
      {!mode && (sla ? <>
        <h3>SLA: {sla.source_name}</h3>
        <Facts items={[["In force", `${sla.terms.valid_from} to ${sla.terms.valid_until}`], ["Uptime", sla.terms.uptime_percent ? `${sla.terms.uptime_percent}% per ${sla.terms.uptime_period}` : "Not promised"], ["Restore within", sla.terms.resolution_minutes ? minutes(sla.terms.resolution_minutes) : "Not promised"], ["Breach notice within", sla.terms.breach_notice_minutes ? minutes(sla.terms.breach_notice_minutes) : "Not promised"]]} />
        <h3>Gaps against the business impact analysis</h3>{sla.gaps.length ? <ul className="plain-list">{sla.gaps.map((g, i) => <li key={i}>{g.text}</li>)}</ul> : <p>No gap was found.</p>}
        <h3>Wording of the contract</h3><p>{Object.entries(sla.scan.topics).map(([t, s]) => <span key={t} style={{ marginRight: "1rem", display: "inline-block" }}>{label(t)} <State value={s as string} /></span>)}</p>
        {sla.scan.clauses.map((c, i) => <div key={i}><p>"{c.text}"</p>{c.problems.length ? <ul className="plain-list problem">{c.problems.map((p) => <li key={p}>{p}</li>)}</ul> : <p className="soft">Clear.</p>}</div>)}
        <p className="note">The scan uses fixed English word lists of the team (Q18). It helps a person read, and is not legal advice.</p></> : <Note kind="warn">No SLA is stored for this vendor.</Note>)}
      {!mode && vendor.measurements.length > 0 && <><h3>Measured uptime</h3><div className="table-box"><table><caption className="sr">Measured uptime</caption><thead><tr><th>Period</th><th className="num">Downtime</th><th className="num">Allowed</th><th className="num">Uptime</th><th>Result</th></tr></thead><tbody>{vendor.measurements.map((m) => <tr key={m.id}><td>{day(m.period_start)} to {day(m.period_end)}</td><td className="num">{m.downtime_minutes} min</td><td className="num">{m.result.allowed_minutes ? `${m.result.allowed_minutes} min` : "Not promised"}</td><td className="num">{m.result.actual_percent}%</td><td>{m.result.met == null ? <State value="No promise" /> : <State value={m.result.met ? "MET" : "MISSED"} text={m.result.met ? "Met" : "Missed"} />}</td></tr>)}</tbody></table></div></>}
    </div></Dialog>);
}

export default function Vendors() {
  const vendors = useGet<Vendor[]>("vendors");
  const assets = useAssets();
  const host = useHost();
  const [open, setOpen] = useState("");
  const [adding, setAdding] = useState(false);
  const send = useSend<S["VendorRead"]>("Vendor added");
  const row = vendors.data?.find((v) => v.vendor_id === open);
  return (
    <Page title="Vendor SLA management" intro="What each vendor promises, compared with what our systems need." actions={<button className="btn primary" onClick={() => setAdding(true)}>Add a vendor</button>}>
      <Load query={vendors}>{(rows) => (
        <>
          {rows.length > 0 && <div className="grid2"><Panel title="Vendors by state"><Bars caption="Vendors by state" items={["NO_SLA", "GAPS", "OK"].map((s) => ({ key: s, name: <State value={s} />, value: rows.filter((v) => v.status === s).length }))} /></Panel>
            <Panel title="Gaps per vendor"><Bars caption="Gaps per vendor" items={rows.filter((v) => v.sla).map((v) => ({ key: v.vendor_id, name: v.name, value: v.sla!.gaps.length }))} />{!rows.some((v) => v.sla) && <p className="soft">No SLA was checked yet.</p>}</Panel></div>}
          <Panel><Table caption="Vendors" noun="vendor" rows={rows} id={(v) => v.vendor_id} empty="No vendors yet" emptyText={<button className="btn" onClick={() => setAdding(true)}>Add the first vendor</button>} search={(v) => `${v.name} ${v.service} ${v.contact} ${v.asset_ids.map(host).join(" ")}`}
            filters={[{ name: "State", options: [["NO_SLA", "No SLA"], ["GAPS", "Gaps"], ["OK", "OK"]], test: (v, x) => v.status === x }, { name: "System", options: (assets.data ?? []).map((a) => [a.asset_id, a.hostname]), test: (v, x) => v.asset_ids.includes(x) }]}
            columns={[{ head: "Vendor", sort: (v) => v.name, cell: (v) => <><strong>{v.name}</strong><small>{v.service}</small></> }, { head: "Systems", cell: (v) => v.asset_ids.map(host).join(", ") }, { head: "SLA until", sort: (v) => v.sla?.terms.valid_until ?? "", cell: (v) => v.sla?.terms.valid_until ?? "None" },
              { head: "Uptime", cell: (v) => (v.sla?.terms.uptime_percent ? `${v.sla.terms.uptime_percent}%` : "Not promised") }, { head: "State", sort: (v) => v.status, cell: (v) => <State value={v.status} /> }, { head: "", cell: (v) => <button className="btn small" onClick={() => setOpen(v.vendor_id)}>Open</button> }]} /></Panel>
        </>)}</Load>
      {row && <VendorView key={row.vendor_id} vendor={row} onClose={() => setOpen("")} />}
      {adding && <Dialog title="Add a vendor" onClose={() => setAdding(false)}><Load query={assets}>{(all) => <Form submit="Add vendor" busy={send.isPending} error={send.error} onCancel={() => setAdding(false)} onSubmit={(body) => send.mutate({ path: "vendors", body }, { onSuccess: (v) => { setAdding(false); setOpen(v.vendor_id); } })}
        fields={[{ name: "name", label: "Vendor" }, { name: "service", label: "What they provide" }, { name: "contact", label: "Contact" }, { name: "asset_ids", label: "Systems that depend on them", type: "checks", options: all.map((a) => [a.asset_id, a.hostname]) }]} />}</Load></Dialog>}
    </Page>);
}
