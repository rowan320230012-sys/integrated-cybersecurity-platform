import { useEffect, useRef, type ReactNode } from "react";
import { AlertTriangle, Inbox, X } from "lucide-react";
import type { ApiError } from "../lib/api";
import { toneStyle, useLevels } from "../lib/data";
import { label } from "../lib/format";

export function Page({ title, intro, actions, children }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => { document.title = `${title} · GRC Platform`; }, [title]);
  return (
    <>
      <header className="page-head">
        <div><h1>{title}</h1>{intro && <p>{intro}</p>}</div>
        {actions && <div className="actions">{actions}</div>}
      </header>
      {children}
    </>
  );
}

export function Panel({ title, note, actions, children, className = "" }: { title?: ReactNode; note?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && <div className="panel-head">{title && <h2>{title}</h2>}{actions && <div className="actions">{actions}</div>}</div>}
      {children}
      {note && <p className="note">{note}</p>}
    </section>
  );
}

/** Loading, error and empty states in one place, so that every page treats them the same way. */
export function Load<T>({ query, children, empty, isEmpty }: {
  query: { data: T | undefined; error: ApiError | null; isPending: boolean; refetch: () => unknown };
  children: (data: T) => ReactNode;
  empty?: ReactNode;
  isEmpty?: (data: T) => boolean;
}) {
  if (query.data !== undefined) {
    const nothing = isEmpty ? isEmpty(query.data) : Array.isArray(query.data) && query.data.length === 0;
    return <>{query.error && <Problem error={query.error} retry={query.refetch} stale />}{nothing && empty ? empty : children(query.data)}</>;
  }
  if (query.error) return <Problem error={query.error} retry={query.refetch} />;
  return <div className="skeleton" role="status" aria-label="Loading"><i /><i /><i /></div>;
}

export function Problem({ error, retry, stale }: { error: ApiError; retry?: () => unknown; stale?: boolean }) {
  return (
    <div className="alert bad" role="alert">
      <AlertTriangle size={18} aria-hidden />
      <div>{stale && <strong>This may be out of date. </strong>}{error.message}</div>
      {retry && <button className="btn small" onClick={() => retry()}>Try again</button>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><Inbox size={26} aria-hidden /><strong>{title}</strong>{children && <div>{children}</div>}</div>;
}

export function Note({ kind = "info", children }: { kind?: "info" | "warn" | "bad" | "good"; children: ReactNode }) {
  return <div className={`alert ${kind}`}><div>{children}</div></div>;
}

export function Level({ method, value, empty = "Not assessed" }: { method: string | null | undefined; value: string | null | undefined; empty?: string }) {
  const { tone } = useLevels();
  return <span className="level" style={toneStyle(tone(method, value))}>{value ? label(value) : empty}</span>;
}

const GOOD = ["OK", "VALID", "APPROVED", "COMPLETED", "SENT_ON_TIME", "SENT", "NOT_NEEDED", "SIGNED", "valid", "executed", "verified", "implemented", "clear", "MET", "CLOSED"];
const WARN = ["VALID_WITH_GAPS", "WARNING", "PENDING_CISO_APPROVAL", "pending_approval", "DRAFT", "NO_SLA", "WAITING", "NO_FIXED_DEADLINE", "missing", "partial", "cannot_check", "not_mentioned"];
const BAD = ["GAPS", "INVALID", "OVERDUE", "IMMEDIATE", "REJECTED", "SENT_LATE", "broken", "failed", "rejected", "drifted", "flagged", "MISSED"];
const WORDS: Record<string, string> = { PENDING_CISO_APPROVAL: "Waiting for CISO", OK: "OK", NO_SLA: "No SLA", IMMEDIATE: "Send now", RUNNING: "Running" };

export function State({ value, text }: { value: string; text?: string }) {
  const kind = GOOD.includes(value) ? "good" : WARN.includes(value) ? "warn" : BAD.includes(value) ? "bad" : "plain";
  return <span className={`state ${kind}`}>{text ?? WORDS[value] ?? label(value)}</span>;
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return <dl className="facts">{items.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>;
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (tab: T) => void; tabs: [T, string][] }) {
  return (
    <div className="tabs" role="group" aria-label="Sections">
      {tabs.map(([id, text]) => <button key={id} type="button" aria-pressed={id === value} onClick={() => onChange(id)}>{text}</button>)}
    </div>
  );
}

export function Dialog({ title, onClose, wide, children }: { title: string; onClose: () => void; wide?: boolean; children: ReactNode }) {
  const box = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = box.current!;
    if (!dialog.open) dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog ref={box} className={wide ? "wide" : ""} aria-label={title} onCancel={(e) => { if (e.target === box.current) { e.preventDefault(); onClose(); } }}>
      <div className="dialog-head"><h2>{title}</h2><button type="button" className="icon-btn" aria-label="Close" onClick={onClose}><X size={20} /></button></div>
      <div className="dialog-body">{children}</div>
    </dialog>
  );
}
