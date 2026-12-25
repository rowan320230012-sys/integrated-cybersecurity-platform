import type { CSSProperties, ReactNode } from "react";
import { levelsOf, toneOf, toneStyle } from "../lib/data";
import { label, minutes, money, when } from "../lib/format";
import type { Method, S } from "../lib/types";

function Legend({ items }: { items: [string, string, CSSProperties?][] }) {
  return <ul className="legend">{items.map(([kind, text, style]) => <li key={text}><i className={kind} style={style} />{text}</li>)}</ul>;
}

/** Risks per level, for one method. Two bars: before and after the safeguards that count. */
export function LevelBars({ count, method }: { count: S["MethodCount"]; method: Method | undefined }) {
  const levels = [...count.levels].reverse();
  const bar = (kind: "inherent" | "residual", name: string) => (
    <div className="stack-row"><span>{name}</span>
      <div className="stack" role="img" aria-label={`${name}: ${levels.filter((l) => l[kind]).map((l) => `${l[kind]} ${label(l.level)}`).join(", ") || "none"}`}>
        {levels.filter((l) => l[kind] > 0).map((l) => <b key={l.level} style={{ ...toneStyle(toneOf(method, l.level)), flexGrow: l[kind] }} title={`${label(l.level)}: ${l[kind]}`}>{l[kind]}</b>)}
        {kind === "residual" && count.residual_not_calculated > 0 && <b style={{ ...toneStyle(0), flexGrow: count.residual_not_calculated }} title={`Not calculated: ${count.residual_not_calculated}`}>{count.residual_not_calculated}</b>}
      </div></div>);
  return (
    <figure className="chart"><figcaption>{count.name} <span>{count.risks} {count.risks === 1 ? "risk" : "risks"}</span></figcaption>
      {bar("inherent", "Inherent")}{bar("residual", "Residual")}
      <Legend items={levels.map((l) => ["", label(l.level), toneStyle(toneOf(method, l.level))])} />
    </figure>);
}

export function Bars({ items, unit, caption }: { items: { name: ReactNode; key: string; value: number; tone?: string; text?: string }[]; unit?: string; caption: string }) {
  const most = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="bars" aria-label={caption}>{items.map((i) => (
      <li key={i.key}><span className="bar-name">{i.name}</span>
        <span className="bar-track"><i className={i.tone ?? "main"} style={{ width: `${(i.value / most) * 100}%` }} /></span>
        <span className="bar-value">{i.text ?? `${money(i.value)}${unit ? ` ${unit}` : ""}`}</span></li>))}</ul>);
}

/** Restore + resume time against the longest time the business can wait. One scale per row. */
export function RecoveryBar({ rto, wrt, mtd }: { rto: number; wrt: number; mtd: number }) {
  const scale = Math.max(rto + wrt, mtd) || 1;
  const width = (n: number) => ({ width: `${(n / scale) * 100}%` });
  return (
    <div className="recovery" role="img" aria-label={`RTO ${minutes(rto)} plus WRT ${minutes(wrt)} against MTD ${minutes(mtd)}`}>
      <i className="rto" style={width(rto)} title={`RTO ${minutes(rto)}`} /><i className="wrt" style={width(wrt)} title={`WRT ${minutes(wrt)}`} />
      <u style={{ left: `${(mtd / scale) * 100}%` }} title={`MTD ${minutes(mtd)}`} />
    </div>);
}
export const RecoveryLegend = () => <Legend items={[["rto", "RTO: restore the system"], ["wrt", "WRT: check and resume work"], ["mtd", "MTD: longest the business can wait"]]} />;

/** Levels over time. Only assessments of one method, because levels of two methods cannot be compared. */
export function LevelHistory({ rows, method }: { rows: S["AssessmentRead"][]; method: Method }) {
  const levels = levelsOf(method);
  const [W, H, L, T] = [720, 40 + levels.length * 34, 150, 14];
  const inner = W - L - 24;
  const x = (i: number) => L + (rows.length === 1 ? inner / 2 : (i / (rows.length - 1)) * inner);
  const y = (level: string | null) => T + (levels.length - 1 - levels.indexOf(level ?? "")) * 34 + 12;
  const path = (key: "inherent_level" | "residual_level", shift: number) => {
    let d = "";
    rows.forEach((r, i) => { if (r[key]) d += d ? ` H ${x(i)} V ${y(r[key]) + shift}` : `M ${x(i)} ${y(r[key]) + shift}`; });
    return d;
  };
  return (
    <figure className="chart"><div className="chart-scroll">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Inherent and residual level over ${rows.length} assessments. The same values are in the table below.`}>
        {levels.map((l) => <g key={l}><line x1={L - 8} x2={W - 12} y1={y(l)} y2={y(l)} className="grid" /><text x={L - 16} y={y(l) + 4} textAnchor="end">{label(l)}</text></g>)}
        {/* The lines are moved apart a little, so that both stay visible on the same level. */}
        <path d={path("inherent_level", -3)} className="line inherent" /><path d={path("residual_level", 3)} className="line residual" />
        {rows.map((r, i) => <g key={r.id}>
          <circle cx={x(i)} cy={y(r.inherent_level) - 3} r="5" className="dot inherent"><title>{`${when(r.created_at)}: inherent ${label(r.inherent_level)}`}</title></circle>
          {r.residual_level && <rect x={x(i) - 5} y={y(r.residual_level) - 2} width="10" height="10" className="dot residual"><title>{`${when(r.created_at)}: residual ${label(r.residual_level)}`}</title></rect>}
          <text x={x(i)} y={H - 4} textAnchor="middle">{i + 1}</text></g>)}
      </svg></div>
      <Legend items={[["inherent", "Inherent"], ["residual square", "Residual"]]} />
      <p className="note">Numbers under the chart count the assessments, oldest first. The distance between them is not time.</p>
    </figure>);
}

export function Meter({ value, max, text }: { value: number; max: number; text: string }) {
  return <div className="meter"><div role="img" aria-label={text}><i style={{ width: `${max ? Math.min(100, (value / max) * 100) : 0}%` }} /></div><span>{text}</span></div>;
}
