import { useSearchParams, Link } from "react-router";
import { useGet, useSend } from "../lib/api";
import { levelsOf, useHost, useLevels, useMethods, useRisks } from "../lib/data";
import { choice, useInputs } from "../lib/inputs";
import type { Assessment, Risk } from "../lib/types";
import { Empty, Facts, Level, Load, Note, Page, Panel } from "../ui/basic";
import { AssessmentResult } from "../ui/Assessment";
import { Form } from "../ui/Form";

function AssessForm({ risk, methodId }: { risk: Risk; methodId: string }) {
  const { find } = useLevels();
  const inputs = useInputs()(methodId);
  const history = useGet<Assessment[]>(`risks/${risk.risk_id}/history?limit=1`);
  const send = useSend<Assessment>("Assessment saved");
  const method = find(methodId);
  if (!inputs.length || !history.data) return <Load query={history}>{() => <p className="soft" role="status">Loading the method's questions</p>}</Load>;
  const last = history.data[0]?.method === methodId ? history.data[0] : undefined;
  return (
    <>
      <Panel title="Your judgement" note={last ? "Filled in from the last assessment with this method. Linked findings and containments are applied again by the service." : undefined}>
        <Form submit="Assess risk" busy={send.isPending} error={send.error}
          initial={Object.fromEntries(Object.entries(last?.inputs ?? {}).map(([k, v]) => [k, String(v)]))}
          fields={[
            ...inputs.map((i) => (i.values
              ? { name: i.name, label: i.text, type: "select" as const, options: i.values.map((v): [string, string] => [String(v), choice(method, i.name, v)]) }
              : { name: i.name, label: i.text, type: i.long ? ("long" as const) : ("text" as const) })),
            { name: "rationale", label: "Reason for these values", type: "long" as const }]}
          onSubmit={({ rationale, ...typed }) => {
            // A choice is sent with the type that the method lists: 3 and not "3".
            const body = Object.fromEntries(inputs.map((i) => [i.name, i.values ? i.values.find((v) => String(v) === typed[i.name]) : typed[i.name]]));
            send.mutate({ path: `risks/${risk.risk_id}/recalculate`, body: { method: methodId, inputs: body, rationale } }, { onSuccess: () => document.getElementById("result")?.scrollIntoView?.({ block: "start" }) });
          }} />
      </Panel>
      <div id="result">{send.data && <Panel title="Result" actions={<><Link className="btn small" to={`/history?risk=${risk.risk_id}`}>See history</Link><Link className="btn small" to={`/risks/${risk.risk_id}`}>Open the risk</Link></>}><AssessmentResult row={send.data} /></Panel>}</div>
    </>);
}

export default function Assess() {
  const [params, setParams] = useSearchParams();
  const risks = useRisks();
  const methods = useMethods();
  const host = useHost();
  const risk = risks.data?.find((r) => r.risk_id === params.get("risk"));
  const id = params.get("method") ?? risk?.method ?? "nist_sp_800_30";
  const method = methods.data?.find((m) => m.id === id);
  const set = (key: string, value: string) => { const next = new URLSearchParams(params); if (value) next.set(key, value); else next.delete(key); if (key === "risk") next.delete("method"); setParams(next); };
  return (
    <Page title="Risk assessment" intro="Choose a risk and a method. You give the judgement; the method's own tables give the level.">
      <Load query={risks} empty={<Panel><Empty title="There is no risk to assess"><Link className="btn" to="/risks?new=1">Add a risk</Link></Empty></Panel>}>{(rows) => (
        <Panel className="form"><div className="fields">
          <div className="field"><label htmlFor="risk">Risk</label><select id="risk" value={risk?.risk_id ?? ""} onChange={(e) => set("risk", e.target.value)}><option value="">Choose a risk</option>{rows.map((r) => <option key={r.risk_id} value={r.risk_id}>{r.title} ({host(r.asset_id)}){r.method ? "" : ", not assessed"}</option>)}</select></div>
          <div className="field"><label htmlFor="method">Method</label><select id="method" value={id} onChange={(e) => set("method", e.target.value)}>{(methods.data ?? []).map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}</select></div>
        </div></Panel>)}</Load>
      {risk && risk.method && risk.method !== id && <Note kind="warn">This risk is now assessed with another method. Levels of two methods cannot be compared, so a new method starts a new line in the history.</Note>}
      <div className="grid2 wide-left">
        <div>{risk ? <AssessForm key={`${risk.risk_id}${id}`} risk={risk} methodId={id} /> : <Panel><Empty title="Choose a risk to start" /></Panel>}</div>
        <div>
          {risk && <Panel title="Now"><Facts items={[["Inherent", <Level method={risk.method} value={risk.inherent_level} />], ["Residual", <Level method={risk.method} value={risk.residual_level} empty="Not calculated" />]]} /></Panel>}
          {method && <Panel title="About this method"><div className="stack-y"><p>{method.note}</p>{method.limits && <p><strong>Limits:</strong> {method.limits}</p>}<p className="soft">Source: {method.source.document}. Status: {method.source_status}.</p>
            <h3>Its levels, highest first</h3><ul className="plain-list">{[...levelsOf(method)].reverse().map((l) => <li key={l}><Level method={method.id} value={l} /> {method.meaning?.[l]}</li>)}</ul></div></Panel>}
        </div>
      </div>
    </Page>);
}
