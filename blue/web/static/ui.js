// Small helpers. Text from logs only ever becomes text nodes, never HTML.
export function h(tag, props = {}, ...children) {
  const svg = ["svg", "path", "rect", "line", "text", "g", "polyline", "circle", "title"].includes(tag);
  const el = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (name === "width%") el.style.width = `${value}%`;
    else el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

export async function api(path, method = "GET", body = undefined) {
  const file = body instanceof Blob;
  let reply;
  try {
    reply = await fetch(`/api/${path}`, {
      method, headers: { "X-Blue-UI": "1", ...(body && !file ? { "Content-Type": "application/json" } : {}) },
      body: file || !body ? body : JSON.stringify(body),
    });
  } catch {
    throw new Error("The Blue Team server does not answer. Is it still running?");
  }
  const data = reply.status === 204 ? null : await reply.json().catch(() => null);
  if (reply.ok) return data;
  if (reply.status === 401 && path !== "session") window.dispatchEvent(new Event("signed-out"));
  const detail = data?.detail;
  const text = Array.isArray(detail) ? detail.map((d) => `${d.loc.at(-1)}: ${d.msg}`).join("; ") : detail;
  throw Object.assign(new Error(text || `The server answered ${reply.status}`), { status: reply.status });
}

const ICONS = {
  overview: "M4 4h7v7H4zM13 4h7v4h-7zM13 11h7v9h-7zM4 14h7v6H4z",
  collectors: "M4 6c0-3 16-3 16 0v12c0 3-16 3-16 0zM4 6c0 3 16 3 16 0M4 12c0 3 16 3 16 0",
  events: "M4 6h16M4 12h16M4 18h10", alerts: "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4",
  rules: "M4 7h9M17 7h3M4 17h3M11 17h9M13 5v4M9 15v4", anomalies: "M3 12h4l3-8 4 16 3-8h4",
  model: "M8 8h8v8H8zM5 5h14v14H5zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3",
  incidents: "M12 4l9 16H3zM12 10v4M12 17v.500", response: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM9 12l2 2 4-4",
  evidence: "M4 7h16v13H4zM3 3h18v4H3zM10 12h4", health: "M4 13h3l2-4 4 8 2-4h5M4 4h16v16H4z",
  settings: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.600l2.1 2.100M16.3 16.300l2.1 2.100M5.6 18.400l2.1-2.100M16.3 7.700l2.1-2.1",
  out: "M10 4H5v16h5M14 8l4 4-4 4M18 12H9", menu: "M4 7h16M4 12h16M4 17h16", close: "M6 6l12 12M18 6L6 18",
};
export const icon = (name) => h("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": "true" }, h("path", { d: ICONS[name] }));

export const words = (text) => String(text ?? "").replace(/^lat_/, "").replaceAll("_", " ").replace(/\b(arp|dns|ml|ip|ips)\b/g, (w) => w.toUpperCase()).replace(/^./, (c) => c.toUpperCase());
export const time = (iso) => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 19)}` : "–");
export const share = (n) => (n === null || n === undefined ? "–" : `${(n * 100).toFixed(1)}%`);
export const num = (n) => Number(n).toLocaleString("en");

const TONES = {
  critical: "bad", high: "orange", medium: "warn", low: "calm", active: "good", ok: "good", problem: "bad", failing: "bad",
  "check bad lines": "warn", new: "main", reviewing: "warn", open: "bad", investigating: "warn", resolved: "good",
  pending_approval: "warn", executed: "good", dry_run: "good", rejected: "calm", failed: "bad", sent: "good",
  "changed since sent": "warn", lab: "main", synthetic: "purple", incident: "main",
};
export const badge = (state, text) => h("span", { class: `badge ${TONES[state] || "calm"}` }, text || words(state));
export const mono = (text) => h("span", { class: "mono" }, text || "–");
export const button = (text, onclick, kind = "") => h("button", { type: "button", class: `btn ${kind}`, onclick }, text);
export const panel = (title, ...body) => h("section", { class: "panel" }, title && h("h2", {}, title), ...body);
export const note = (text, tone = "info") => h("p", { class: `note ${tone}`, role: tone === "bad" ? "alert" : "status" }, text);
export const empty = (title, text, ...more) => h("div", { class: "empty" }, h("strong", {}, title), h("p", {}, text), ...more);
export const facts = (pairs) => h("dl", { class: "facts" }, pairs.filter(Boolean).map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v ?? "–"))));
export const field = (label, input, hint) => h("label", { class: "field" }, h("span", {}, label), input, hint && h("small", {}, hint));
export const select = (props, options) => h("select", props, options.map((o) => {
  const [value, text] = Array.isArray(o) ? o : [o, words(o)];
  return h("option", { value, selected: value === props.value }, text);
}));

export function toast(text, tone = "good") {
  document.querySelector(".toast")?.remove();
  const box = h("div", { class: `toast ${tone}`, role: tone === "bad" ? "alert" : "status" }, text);
  (document.querySelector("dialog[open]") || document.body).append(box);
  setTimeout(() => box.remove(), tone === "bad" ? 9000 : 5000);
}

// Run an action once: the button is off while the server works, and an error is shown.
export const act = (work) => async (event) => {
  event.preventDefault();
  const target = event.submitter || event.currentTarget;
  target.disabled = true;
  target.setAttribute("aria-busy", "true");
  try { await work(event); } catch (error) { toast(error.message, "bad"); } finally {
    target.disabled = false;
    target.removeAttribute("aria-busy");
  }
};

export function open(title, ...body) {
  document.querySelector("dialog")?.remove();
  const box = h("dialog", { "aria-label": title, onclose: () => { document.body.append(...box.querySelectorAll(".toast")); box.remove(); }, onclick: (e) => e.target === box && box.close() },
    h("div", { class: "sheet" }, h("header", {}, h("h2", {}, title),
      h("button", { class: "round", type: "button", "aria-label": "Close", onclick: () => box.close() }, icon("close"))), ...body));
  document.body.append(box);
  box.showModal();
  return box;
}

// Ask for a text before an action. `required` texts cannot be empty.
export function ask(title, text, label, required, work) {
  const input = h("textarea", { rows: 3, maxlength: 1000, required });
  const box = open(title, h("p", {}, text), h("form", { onsubmit: act(async () => { await work(input.value); box.close(); }) },
    field(required ? "Reason (required)" : "Note (optional)", input),
    h("div", { class: "actions" }, h("button", { class: "btn primary" }, label), button("Cancel", () => box.close()))));
}

export function table(columns, rows, onrow) {
  return h("div", { class: "scroll", tabindex: 0 }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map(([name]) => h("th", { scope: "col" }, name)))),
    h("tbody", {}, rows.map((row) => h("tr", onrow && {
      class: "link", tabindex: 0, onclick: () => onrow(row), onkeydown: (e) => e.key === "Enter" && onrow(row),
    }, columns.map(([, cell]) => h("td", {}, cell(row))))))));
}

// A table with search, filters and pages. `path` is the API path; the server does the filtering.
export function list({ path, filters = [], columns, onrow, nothing, start = {}, before, search = true, size = 25, render }) {
  const state = { page_number: 1, size, ...start };
  const body = h("div", { "aria-live": "polite" });
  let turn = 0;
  const load = async () => {
    const mine = ++turn;
    body.classList.add("busy");
    if (!body.children.length) body.append(loading());
    try {
      const query = new URLSearchParams(Object.entries(state).filter(([, v]) => v !== "" && v !== false));
      const data = await api(`${path}?${query}`);
      if (mine !== turn) return;
      const pages = Math.max(1, Math.ceil(data.total / size));
      if (state.page_number > pages) { state.page_number = pages; load(); return; }
      const filtered = Object.entries(state).some(([k, v]) => !["page_number", "size"].includes(k) && v);
      const go = (step) => () => { state.page_number += step; load(); };
      body.replaceChildren(...[before?.(data), data.items.length ? (render ? render(data.items) : table(columns, data.items, onrow))
        : filtered ? empty("Nothing matches", "Change the search or the filters.") : nothing(data),
      data.total > 0 && h("div", { class: "pages" },
        h("span", {}, `${num((state.page_number - 1) * size + 1)}–${num(Math.min(state.page_number * size, data.total))} of ${num(data.total)}`),
        h("button", { class: "btn", type: "button", disabled: state.page_number <= 1, onclick: go(-1) }, "Previous"),
        h("button", { class: "btn", type: "button", disabled: state.page_number >= pages, onclick: go(1) }, "Next"))].filter(Boolean));
    } catch (error) {
      if (mine === turn) body.replaceChildren(failed(error, load));
    } finally { if (mine === turn) body.classList.remove("busy"); }
  };
  const change = (name) => (e) => { state[name] = e.target.value; state.page_number = 1; load(); };
  let wait;
  const bar = h("div", { class: "filters" },
    search && h("input", { type: "search", placeholder: "Search", "aria-label": "Search", maxlength: 200, value: state.search,
      oninput: (e) => { clearTimeout(wait); wait = setTimeout(() => change("search")(e), 250); } }),
    filters.map(([name, label, options]) => select({ "aria-label": label, value: state[name] ?? "", onchange: change(name) },
      [["", label], ...options])));
  load();
  const box = h("section", { class: "panel" }, (search || filters.length > 0) && bar, body);
  box.reload = load;
  return box;
}

export const loading = () => h("p", { class: "loading", role: "status" }, "Loading…");
export const failed = (error, again) => h("div", { class: "empty bad", role: "alert" }, h("strong", {}, "This could not be loaded"),
  h("p", {}, error.message), again && button("Try again", again));

// --- charts: one measure, one color, the value on hover and in the label ---

const tip = (text) => h("title", {}, text);

export function columnsChart(rows, label) {          // rows: [name, value]
  const W = 640, H = 200, left = 34, bottom = 24, top = 12;
  const max = Math.max(1, ...rows.map((r) => r[1]));
  const step = Math.max(1, Math.ceil(max / 4)), high = step * Math.ceil(max / step);
  const slot = (W - left) / rows.length, y = (v) => top + (H - top - bottom) * (1 - v / high);
  const ticks = Array.from({ length: high / step + 1 }, (_, i) => i * step);
  return h("div", { class: "plot", tabindex: 0 }, h("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": `${label}: ${rows.filter((r) => r[1]).map((r) => r.join(" ")).join(", ")}` },
    ticks.map((t) => h("g", {}, h("line", { x1: left, x2: W, y1: y(t), y2: y(t), class: "grid" }),
      h("text", { x: left - 6, y: y(t) + 4, "text-anchor": "end" }, num(t)))),
    rows.map(([name, value], i) => {
      const width = Math.min(24, slot - 2), x = left + slot * i + (slot - width) / 2, r = Math.min(4, (H - bottom - y(value)) || 0);
      return h("g", { class: "hit" }, tip(`${name}: ${num(value)}`), h("rect", { x: left + slot * i, y: top, width: slot, height: H - top - bottom, class: "target" }),
        value > 0 && h("path", { class: "bar", d: `M${x} ${H - bottom}V${y(value) + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${H - bottom}z` }),
        (rows.length <= 14 || i % 3 === 0) && h("text", { x: left + slot * (i + 0.5), y: H - 7, "text-anchor": "middle" }, name));
    })));
}

export const barsList = (rows) => {                  // rows: {label, value, text, tone}
  const max = Math.max(...rows.map((r) => r.value), 0) || 1;
  return h("ul", { class: "bars" }, rows.map((r) => h("li", {}, h("span", {}, r.label),
    h("span", { class: "track" }, h("span", { class: `fill ${r.tone || ""}`, "width%": (100 * r.value) / max })), h("b", {}, r.text ?? num(r.value)))));
};

export function linesChart(rows, series, mark) {     // rows: {threshold, precision, recall}
  const W = 640, H = 240, L = 40, B = 38, T = 12, R = 14;
  const x = (v) => L + (W - L - R) * v, y = (v) => T + (H - T - B) * (1 - v);
  return h("div", { class: "plot", tabindex: 0 }, h("div", { class: "legend" }, series.map(([, name, tone]) => h("span", { class: tone }, name))),
    h("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "Precision and recall at every threshold" },
      [0, 0.25, 0.5, 0.75, 1].map((t) => h("g", {}, h("line", { x1: L, x2: W - R, y1: y(t), y2: y(t), class: "grid" }),
        h("text", { x: L - 6, y: y(t) + 4, "text-anchor": "end" }, t), h("text", { x: x(t), y: H - 20, "text-anchor": "middle" }, t))),
      h("text", { x: (W + L) / 2, y: H - 3, "text-anchor": "middle" }, "Threshold"),
      h("line", { x1: x(mark), x2: x(mark), y1: T, y2: H - B, class: "mark" }),
      series.map(([key, , tone]) => h("polyline", { class: `line ${tone}`, points: rows.filter((r) => r[key] !== null).map((r) => `${x(r.threshold)},${y(r[key])}`).join(" ") })),
      rows.map((r) => h("g", { class: "hit" }, tip(`Threshold ${r.threshold}: ${series.map(([k, n]) => `${n} ${share(r[k])}`).join(", ")}`),
        h("rect", { x: x(r.threshold) - 14, y: T, width: 28, height: H - T - B, class: "target" })))));
}
