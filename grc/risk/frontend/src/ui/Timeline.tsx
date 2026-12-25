import { Link } from "react-router";
import { useGet } from "../lib/api";
import { label, when } from "../lib/format";
import { pageOf } from "../lib/session";
import type { S } from "../lib/types";
import { Level, Load } from "./basic";

const Step = ({ name, step, method }: { name: string; step: S["LevelStep"]; method?: string | null }) => (
  <>{name} {step.before && step.before !== step.after && <><Level method={method} value={step.before} /> to </>}<Level method={method} value={step.after} empty="Not calculated" />{step.before && step.before === step.after ? " (no change)" : ""}</>);

/** methods: the method of each assessment, oldest first, because the timeline itself does not name it. */
export function Timeline({ risk, methods }: { risk: string; methods: string[] }) {
  const query = useGet<S["TimelineRead"]>(`risks/${risk}/timeline`, true);
  return (
    <Load query={query}>{({ events }) => {
      let at = -1;
      return (
        <ol className="timeline">{events.map((e, i) => {
          if (e.inherent) at += 1;
          return (
            <li key={i} className={e.kind}>
              <p className="soft">{when(e.at)} · {e.kind === "review" ? "After-action review" : label(e.kind)}{e.role && ` · By ${e.role}`}</p>
              <h3>{e.page ? <Link to={pageOf(e.page)}>{e.title}</Link> : e.title}</h3>
              {e.inherent && e.residual && <p><Step name="Inherent" step={e.inherent} method={methods[at]} /> · <Step name="Residual" step={e.residual} method={methods[at]} /></p>}
              {e.detail && <p>{e.detail}</p>}
              {e.happened_at && <p className="soft">Reported time: {when(e.happened_at)}</p>}
            </li>);
        })}</ol>);
    }}</Load>);
}
