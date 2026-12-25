import { useMemo, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, Search } from "lucide-react";
import { count } from "../lib/format";
import { Empty } from "./basic";

export interface Column<T> {
  head: string;
  cell: (row: T) => ReactNode;
  /** What to sort by. Without it the column cannot be sorted. */
  sort?: (row: T) => string | number;
  number?: boolean;
}
export interface Filter<T> { name: string; options: [string, string][]; test: (row: T, value: string) => boolean; initial?: string }

const ROWS = 12;

export function Table<T>({ rows, columns, id, search, filters = [], empty = "Nothing here yet", emptyText, noun = "row", caption }: {
  rows: T[]; columns: Column<T>[]; id: (row: T) => string | number;
  /** The text that the search box looks in. */
  search?: (row: T) => string;
  filters?: Filter<T>[]; empty?: string; emptyText?: ReactNode; noun?: string; caption: string;
}) {
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<Record<string, string>>(() => Object.fromEntries(filters.map((f) => [f.name, f.initial ?? ""])));
  const [order, setOrder] = useState<{ at: number; down: boolean } | null>(null);
  const [page, setPage] = useState(0);

  const shown = useMemo(() => {
    const words = text.toLowerCase().split(/\s+/).filter(Boolean);
    const kept = rows.filter((row) => {
      const all = search ? search(row).toLowerCase() : "";
      return words.every((w) => all.includes(w)) && filters.every((f) => !picked[f.name] || f.test(row, picked[f.name]));
    });
    const key = order && columns[order.at]?.sort;
    if (!key) return kept;
    return [...kept].sort((a, b) => {
      const [x, y] = [key(a), key(b)];
      const way = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return order.down ? -way : way;
    });
  }, [rows, columns, filters, search, text, picked, order]);

  if (!rows.length) return <Empty title={empty}>{emptyText}</Empty>;
  const pages = Math.ceil(shown.length / ROWS);
  const now = Math.min(page, Math.max(0, pages - 1));
  const clear = () => { setText(""); setPicked({}); setPage(0); };
  const active = text || Object.values(picked).some(Boolean);
  return (
    <>
      {(search || filters.length > 0) && (
        <div className="toolbar">
          {search && <label className="search"><Search size={16} aria-hidden /><input type="search" placeholder={`Search ${caption.toLowerCase()}`} aria-label={`Search ${caption.toLowerCase()}`} value={text} onChange={(e) => { setText(e.target.value); setPage(0); }} /></label>}
          {filters.map((f) => (
            <label key={f.name} className="filter"><span>{f.name}</span>
              <select value={picked[f.name] ?? ""} onChange={(e) => { setPicked({ ...picked, [f.name]: e.target.value }); setPage(0); }}>
                <option value="">All</option>{f.options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
              </select></label>))}
          <span className="count" role="status">{active ? `${shown.length} of ${count(rows.length, noun)}` : count(rows.length, noun)}</span>
        </div>)}
      {shown.length === 0 ? <Empty title="No match"><button className="btn small" onClick={clear}>Clear search and filters</button></Empty> : (
        <div className="table-box" tabIndex={0} role="region" aria-label={caption}>
          <table><caption className="sr">{caption}</caption>
            <thead><tr>{columns.map((c, i) => {
              const on = order?.at === i;
              return (
                <th key={c.head} className={c.number ? "num" : ""} aria-sort={on ? (order.down ? "descending" : "ascending") : undefined}>
                  {c.sort ? <button onClick={() => setOrder(on ? (order.down ? null : { at: i, down: true }) : { at: i, down: false })}>{c.head}{on && (order.down ? <ArrowDown size={13} aria-hidden /> : <ArrowUp size={13} aria-hidden />)}</button> : c.head}
                </th>);
            })}</tr></thead>
            <tbody>{shown.slice(now * ROWS, (now + 1) * ROWS).map((row) => <tr key={id(row)}>{columns.map((c) => {
              const content = c.cell(row);
              // Short text such as a date or a host name stays on one line.
              const tight = typeof content === "string" && content.length <= 22;
              return <td key={c.head} className={`${c.number ? "num" : ""} ${tight ? "tight" : ""}`}>{content}</td>;
            })}</tr>)}</tbody>
          </table>
        </div>)}
      {pages > 1 && <nav className="pager" aria-label={`${caption}: pages`}>
        <button className="btn small" disabled={!now} onClick={() => setPage(now - 1)}>Previous</button>
        <span>Page {now + 1} of {pages}</span>
        <button className="btn small" disabled={now >= pages - 1} onClick={() => setPage(now + 1)}>Next</button></nav>}
    </>
  );
}
