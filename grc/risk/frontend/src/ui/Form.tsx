import { useId, useState, type FormEvent, type ReactNode } from "react";
import type { ApiError } from "../lib/api";
import { label, today } from "../lib/format";
import { Problem } from "./basic";

export type Values = Record<string, any>;
export interface Field {
  name: string;
  label?: string;
  type?: "text" | "long" | "number" | "date" | "datetime" | "select" | "checks" | "yes" | "custom" | "password";
  options?: [string, string][];
  optional?: boolean;
  min?: number;
  max?: number;
  decimals?: boolean;
  maxLength?: number;
  hint?: ReactNode;
  /** A date that may not be before today, or a time that may not be in the future. */
  limit?: "not_past" | "not_future";
  show?: (values: Values) => boolean;
  render?: (value: any, set: (value: any) => void, problem?: string) => ReactNode;
  /** For fields with their own rule. Returns the problem, or nothing. */
  check?: (value: any, values: Values) => string | undefined;
}

export function problemOf(field: Field, values: Values): string | undefined {
  const value = values[field.name];
  const type = field.type ?? "text";
  if (field.check) { const own = field.check(value, values); if (own) return own; }
  if (type === "custom" || type === "yes") return;
  if (type === "checks") return !field.optional && !value?.length ? "Choose at least one" : undefined;
  const text = String(value ?? "").trim();
  if (!text) return field.optional ? undefined : type === "select" ? "Choose one" : "This is needed";
  if (type === "number") {
    const number = Number(text);
    if (!Number.isFinite(number)) return "Enter a number";
    if (!field.decimals && !Number.isInteger(number)) return "Enter a whole number";
    if (field.min !== undefined && number < field.min) return `Must be ${field.min} or more`;
    if (field.max !== undefined && number > field.max) return `Must be ${field.max.toLocaleString("en-US")} or less`;
  }
  if (type === "date" && field.limit === "not_past" && text < today()) return "This date is in the past";
  if (type === "date" && field.limit === "not_future" && text > today()) return "This date is in the future";
  if (type === "datetime" && field.limit === "not_future" && new Date(`${text}Z`) > new Date()) return "This time is in the future";
  const longest = field.maxLength ?? (type === "long" ? 5000 : 200);
  if (["text", "long"].includes(type) && text.length > longest) return `Use ${longest.toLocaleString("en-US")} characters or fewer`;
}

/** Text from the inputs, as the types the API asks for. */
export function toBody(fields: Field[], values: Values): Values {
  const body: Values = {};
  for (const field of fields) {
    if (field.show && !field.show(values)) continue;
    const value = values[field.name];
    if (["custom", "checks"].includes(field.type ?? "")) body[field.name] = value ?? [];
    else if (field.type === "yes") body[field.name] = Boolean(value);
    else {
      const text = String(value ?? "").trim();
      body[field.name] = !text ? null : field.type === "number" ? Number(text) : field.type === "datetime" ? new Date(`${text}Z`).toISOString() : text;
    }
  }
  return body;
}

export function Form({ fields, initial = {}, onSubmit, error, busy, submit, children, onCancel }: {
  fields: Field[]; initial?: Values; submit: string; busy?: boolean; error?: ApiError | null;
  onSubmit: (body: Values, values: Values) => void;
  /** Shown under the fields, e.g. a live preview. */
  children?: (values: Values) => ReactNode;
  onCancel?: () => void;
}) {
  const [values, setValues] = useState<Values>(initial);
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const base = useId();
  const visible = fields.filter((f) => !f.show || f.show(values));
  const known = new Set(visible.map((f) => f.name));
  const problems = Object.fromEntries(visible.map((f) => [f.name, problemOf(f, values)]));
  const set = (name: string, value: any) => setValues((old) => ({ ...old, [name]: value }));

  function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setTouched(Object.fromEntries(visible.map((f) => [f.name, true])));
    const first = visible.find((f) => problems[f.name]);
    if (first) {
      document.getElementById(`${base}${first.name}`)?.focus();
      return;
    }
    onSubmit(toBody(fields, values), values);
  }
  // Problems the server found in a field that is not on this form.
  const others = Object.entries(error?.fields ?? {}).filter(([name]) => !known.has(name));
  return (
    <form className="form" onSubmit={send} noValidate>
      {error && <Problem error={error} />}
      {others.length > 0 && <ul className="problem">{others.map(([n, p]) => <li key={n}>{label(n)}: {p}</li>)}</ul>}
      <div className="fields">{visible.map((f) => {
        const id = `${base}${f.name}`;
        const problem = (touched[f.name] && problems[f.name]) || error?.fields[f.name];
        const type = f.type ?? "text";
        const shared = {
          id, name: f.name, "aria-invalid": Boolean(problem), "aria-describedby": `${id}-help`,
          value: values[f.name] ?? "", onBlur: () => setTouched((t) => ({ ...t, [f.name]: true })),
          onChange: (e: { target: { value: string } }) => set(f.name, e.target.value),
        };
        const name = <>{f.label ?? label(f.name)}{f.optional && <em> (optional)</em>}</>;
        const help = <span id={`${id}-help`} className="help">{problem ? <span className="problem">{problem}</span> : f.hint}</span>;
        if (type === "yes") return <div className="field full" key={f.name}><label className="tick"><input type="checkbox" id={id} checked={Boolean(values[f.name])} onChange={(e) => set(f.name, e.target.checked)} /> {name}</label>{help}</div>;
        if (type === "checks") return (
          <fieldset className="field full" key={f.name} id={id} tabIndex={-1}><legend>{name}</legend><div className="ticks">{f.options!.map(([v, t]) => {
            const chosen: string[] = values[f.name] ?? [];
            return <label className="tick" key={v}><input type="checkbox" checked={chosen.includes(v)} onChange={(e) => set(f.name, e.target.checked ? [...chosen, v] : chosen.filter((x) => x !== v))} /> {t}</label>;
          })}</div>{help}</fieldset>);
        if (type === "custom") return <fieldset className="field full" key={f.name} id={id} tabIndex={-1}><legend>{name}</legend>{f.render!(values[f.name], (v) => set(f.name, v), problem || undefined)}{help}</fieldset>;
        return (
          <div className={`field ${type === "long" ? "full" : ""}`} key={f.name}><label htmlFor={id}>{name}</label>
            {type === "long" ? <textarea rows={3} {...shared} />
              : type === "select" ? <select {...shared}><option value="">{f.optional ? "None" : "Choose"}</option>{f.options!.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
              : <input {...shared} type={type === "datetime" ? "datetime-local" : type === "number" ? "text" : type} inputMode={type === "number" ? (f.decimals ? "decimal" : "numeric") : undefined} autoComplete="off" />}
            {help}</div>);
      })}</div>
      {children?.(values)}
      <div className="form-foot"><button className="btn primary" disabled={busy}>{busy ? "Saving" : submit}</button>{onCancel && <button type="button" className="btn" onClick={onCancel}>Cancel</button>}</div>
    </form>
  );
}
