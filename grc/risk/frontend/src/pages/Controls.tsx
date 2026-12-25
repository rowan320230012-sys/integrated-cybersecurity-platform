import { useState } from "react";
import { Link } from "react-router";
import { RefreshCw } from "lucide-react";
import { useGet, useList, useSend } from "../lib/api";
import { when } from "../lib/format";
import type { Risk, S } from "../lib/types";
import { Dialog, Empty, Load, Note, Page, Panel, Problem, State } from "../ui/basic";
import { Form } from "../ui/Form";
import { Table } from "../ui/Table";

type Control = S["ControlRead"];
const STATES: [string, string][] = [["drifted", "Drifted"], ["missing", "Missing"], ["partial", "Partial"], ["implemented", "Implemented"]];

export default function Controls() {
  const now = useGet<S["ComplianceRead"]>("compliance");
  const risks = useList<Risk>("risks");
  const sync = useSend("Both parts are up to date");
  const file = useSend("File received");
  const [upload, setUpload] = useState(false);
  const nothing = now.error?.status === 404;
  const title = (id: string) => risks.data?.find((r) => r.risk_id === id)?.title ?? "Open risk";
  const update = <button className="btn primary" disabled={sync.isPending} onClick={() => sync.mutate({ path: "compliance/sync" })}><RefreshCw size={16} aria-hidden /> {sync.isPending ? "Updating" : "Update both parts"}</button>;
  return (
    <Page title="Controls and risks" intro="Company controls from the compliance part, next to the risks they should reduce."
      actions={<><button className="btn" onClick={() => setUpload(true)}>Use files</button>{update}</>}>
      {sync.error && <Problem error={sync.error} />}
      {nothing ? <Panel><Empty title="The two parts have not exchanged data yet">Update both parts to read the controls, and to give compliance the newest findings, incidents and risks.</Empty></Panel>
        : <Load query={now}>{(data) => (
          <>
            <Note>Compliance data written {when(data.generated_at)}, received {when(data.received_at)}{data.source === "file" ? " from a file" : ""}.</Note>
            <Panel title="Controls" note="Drifted: said to be implemented, but verified evidence shows it failing. To link a control, open a risk. The state of a control does not change a risk level.">
              <Table<Control> caption="Controls" noun="control" rows={data.controls} id={(c) => c.control_id}
                search={(c) => [c.control_id, c.title, c.note, ...(c.clauses ?? []), ...(c.risk_ids ?? []).map(title)].join(" ")}
                filters={[{ name: "State", options: STATES, test: (c, v) => c.state === v },
                  { name: "Risk", options: [["yes", "Linked"], ["no", "Not linked"]], test: (c, v) => (c.risk_ids.length > 0) === (v === "yes") }]}
                columns={[
                  { head: "Control", cell: (c) => <><Link to={`/compliance/trace?control=${encodeURIComponent(c.control_id)}`}>{c.control_id}</Link> {c.title}{c.note && <small>{c.note}</small>}</>, sort: (c) => c.control_id },
                  { head: "State", cell: (c) => <State value={c.state} />, sort: (c) => STATES.findIndex(([s]) => s === c.state) },
                  { head: "Clauses it serves", cell: (c) => c.clauses.join(", ") || "None" },
                  { head: "Risks", cell: (c) => c.risk_ids.length ? c.risk_ids.map((id) => <div key={id}><Link to={`/risks/${id}`}>{title(id)}</Link></div>) : c.state === "implemented" ? "None" : <State value="missing" text="Needs review" />, sort: (c) => c.risk_ids.length },
                ]} />
            </Panel>
            <Panel title="Open gaps">
              <Table<S["ComplianceRead"]["gaps"][number]> caption="Open gaps" noun="gap" rows={data.gaps} id={(g) => `${g.citation} ${g.requirement} ${g.state}`} empty="No open gaps"
                search={(g) => `${g.framework} ${g.citation} ${g.requirement}`}
                filters={[{ name: "Framework", options: [...new Set(data.gaps.map((g) => g.framework))].map((f) => [f, f]), test: (g, v) => g.framework === v }]}
                columns={[
                  { head: "Clause", cell: (g) => g.citation, sort: (g) => g.citation },
                  { head: "Requirement", cell: (g) => g.requirement, sort: (g) => g.requirement },
                  { head: "State", cell: (g) => <State value={g.state} />, sort: (g) => g.state },
                ]} />
            </Panel>
          </>)}</Load>}
      {upload && <Dialog title="Exchange files by hand" onClose={() => setUpload(false)}>
        <p className="soft">Only needed when the two parts cannot reach each other.</p>
        <p style={{ margin: "1rem 0" }}><a className="btn" href="/ui/compliance/risk_export.json">Download risk_export.json</a></p>
        <Form fields={[{ name: "file", label: "compliance_export.json", type: "custom", check: (f?: File) => (!f ? "Choose a file" : undefined), render: (_f, set) => <input type="file" accept=".json" aria-label="Compliance file" onChange={(e) => set(e.target.files?.[0])} /> }]} submit="Upload" busy={file.isPending} error={file.error}
          onSubmit={(body) => { const form = new FormData(); form.append("file", body.file); file.mutate({ path: "compliance/file", body: form }, { onSuccess: () => setUpload(false) }); }} />
      </Dialog>}
    </Page>
  );
}
