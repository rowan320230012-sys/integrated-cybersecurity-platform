import { label } from "../lib/format";
import type { Assessment } from "../lib/types";
import { Level } from "./basic";

type StepRow = { table: string; row?: string; column?: string; using?: Record<string, string | number>; result: string | number };
type Change = { rule: string; field: string; chosen?: string; before?: string; used: string; finding_ids?: string[]; incident_ids?: string[] };

const Steps = ({ steps }: { steps: StepRow[] }) => (
  <ul className="plain-list">{steps.map((s, i) => <li key={i}>{s.using
    ? <>{s.table}: {Object.entries(s.using).map(([k, v]) => `${label(k)} ${label(v)}`).join(", ")} gives <strong>{label(s.result)}</strong></>
    : <>Table {s.table}: {label(s.row)} and {label(s.column)} give <strong>{label(s.result)}</strong></>}</li>)}</ul>);

/** How the method reached its levels, step by step, as the service recorded it. */
export function AssessmentResult({ row }: { row: Assessment }) {
  const result = row.result as { steps: StepRow[]; adjustments?: Change[]; decision?: string; residual?: { steps: StepRow[]; adjustments?: Change[]; decision?: string; patch?: { rule: string; finding_ids: string[]; open_finding_ids: string[] } | null } };
  const residual = result.residual;
  return (
    <div className="stack-y">
      <p>Inherent <Level method={row.method} value={row.inherent_level} /> {" "}Residual <Level method={row.method} value={row.residual_level} empty="Not calculated" /></p>
      {result.decision && <p>Method's advice for the inherent level: <strong>{result.decision}</strong></p>}
      <h3>Inherent level</h3>
      {result.adjustments?.map((a, i) => <p key={i}>{label(a.field)}: {label(a.chosen)} became {label(a.used)} because of {a.finding_ids?.length ?? 0} verified finding(s). Rule <span className="mono">{a.rule}</span></p>)}
      <Steps steps={result.steps ?? []} />
      {residual && <><h3>Residual level</h3>
        {residual.patch && <p>{residual.patch.finding_ids.length} finding(s) patched and retested, {residual.patch.open_finding_ids.length} still open. Rule <span className="mono">{residual.patch.rule}</span></p>}
        {residual.adjustments?.map((a, i) => <p key={i}>{label(a.field)}: {label(a.before)} became {label(a.used)} because of {a.incident_ids?.length ?? 0} executed containment(s). Rule <span className="mono">{a.rule}</span></p>)}
        <Steps steps={residual.steps ?? []} />
        {residual.decision && <p>Method's advice for the residual level: <strong>{residual.decision}</strong></p>}</>}
    </div>);
}
