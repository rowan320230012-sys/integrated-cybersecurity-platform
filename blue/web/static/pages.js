import { act, api, ask, badge, barsList, button, columnsChart, empty, facts, field, h, linesChart, list, mono, note, num, open, panel,
  select, share, table, time, toast, words } from "/static/ui.js";

const SOURCES = { journal: "Linux journal (Kali)", auth: "Linux sign-ins", syslog: "Linux syslog", auditd: "Linux audit", suricata: "Suricata", firewall: "Firewall (UFW, iptables)", windows: "Windows and Sysmon" };
const TONE = { critical: "bad", high: "orange", medium: "warn", low: "calm" };
const LEVELS = Object.keys(TONE);
const refresh = () => window.dispatchEvent(new Event("refresh"));
const go = (hash) => { location.hash = hash; };
const head = (title, text, ...right) => h("div", { class: "head" }, h("div", {}, h("h1", {}, title), h("p", {}, text)), h("div", { class: "actions" }, right));
const link = (href, text) => h("a", { href }, text);
const loadSamples = act(async () => {
  const files = await api("collectors/samples", "POST");
  toast(`${files.reduce((sum, f) => sum + f.events, 0)} synthetic events collected from ${files.length} files`);
  refresh();
});
const noLogs = () => empty("No events yet", "Collect a log file, or load the synthetic samples to try the application.",
  h("div", {}, h("a", { class: "btn primary", href: "#/collectors" }, "Go to collectors")));
const syntheticNote = (counts) => counts.synthetic > 0 && note(counts.lab
  ? "Some of these events are synthetic: made up for tests, not recorded. They are marked and never mixed with lab events in detection."
  : "All events here are synthetic: made up for tests, not recorded from a real system.", "purple");

// --- details ---

async function showEvent(id) {
  const e = await api(`events/${id}`);
  open(`Event ${e.id}`, facts([["Time (UTC)", time(e.timestamp_utc)], ["Type", words(e.event_type)], ["Source", SOURCES[e.source]],
    ["Origin", badge(e.provenance)], ["Host", e.hostname], ["User", e.user], ["Process", e.process],
    ["From", mono([e.src_ip, e.attributes.src_port].filter(Boolean).join(" port "))], ["To", mono([e.dst_ip, e.attributes.dst_port].filter(Boolean).join(" port "))],
    ["ATT&CK hint", e.mitre_hint], ["File", e.file], ["Collected", time(e.collected_at)]]),
  h("div", { class: "block" }, h("h3", {}, "Raw log"), h("pre", {}, e.raw_log)),
  Object.keys(e.attributes).length > 0 && h("div", { class: "block" }, h("h3", {}, "Details"), facts(Object.entries(e.attributes).map(([k, v]) => [words(k), String(v)]))));
}
const eventLinks = (ids) => h("div", { class: "actions" }, ids.slice(0, 12).map((id) => button(`Event ${id}`, act(() => showEvent(id)))),
  ids.length > 12 && h("span", { class: "muted" }, `and ${ids.length - 12} more`));

async function showAlert(id) {
  const a = await api(`alerts/${id}`);
  const change = (status, text = "") => api(`alerts/${id}`, "PATCH", { status, note: text }).then(() => { toast("Alert updated"); refresh(); });
  const box = open(words(a.alert_type), facts([["Severity", badge(a.severity)], ["Status", badge(a.status)], ["Host", `${a.hostname} (tier ${a.tier})`],
    ["From", mono(a.src_ip)], ["Users", a.users.join(", ") || "–"], ["Found by", words(a.detector.replace("+", " and "))], ["Score", a.score.toFixed(2)],
    ["Technique", `${a.technique} ${a.technique_name}`], ["Tactic", a.tactic], ["First event (UTC)", time(a.first_event_at)], ["Detected (UTC)", time(a.detected_at)], ["Origin", badge(a.provenance)]]),
  h("p", { class: "muted block" }, "The score is not a probability. It only orders alerts and decides how response requests start."),
  !a.current && note("The current settings no longer raise this alert. It is kept because someone worked on it.", "warn"),
  a.note && note(`Note: ${a.note}`),
  h("div", { class: "block" }, h("h3", {}, "Why"), h("p", {}, a.explanation.rationale)),
  h("div", { class: "block" }, h("h3", {}, "Evidence"), h("pre", {}, a.explanation.evidence.join("\n")), eventLinks(a.event_ids)),
  h("div", { class: "block" }, h("h3", {}, "Next steps"), h("ol", { class: "steps" }, a.next_steps.map((s) => h("li", {}, s)))),
  h("div", { class: "actions" },
    a.incident_id ? h("a", { class: "btn primary", href: `#/incidents/${a.incident_id}` }, "Go to the incident")
      : [a.status !== "dismissed" && button("Open an incident", act(async () => {
        const made = await api(`alerts/${id}/incident`, "POST");
        toast("Incident opened. The evidence is kept."); box.close(); go(`#/incidents/${made.id}`);
      }), "primary"),
      a.status === "new" && button("Start review", act(async () => { await change("reviewing"); box.close(); })),
      a.status !== "dismissed" ? button("Dismiss", () => ask("Dismiss this alert", "Use this for a false alarm. The alert stays in the list with your reason.", "Dismiss", true, (text) => change("dismissed", text)))
        : button("Reopen", act(async () => { await change("new"); box.close(); }))]));
}

const eventColumns = [["Time (UTC)", (e) => mono(time(e.timestamp_utc))], ["Source", (e) => SOURCES[e.source]], ["Type", (e) => words(e.event_type)],
  ["Host", (e) => h("span", { class: "host" }, e.hostname || "–")], ["From", (e) => mono(e.src_ip)], ["User", (e) => e.user || "–"]];
const alertColumns = [["Severity", (a) => badge(a.severity)], ["Alert", (a) => words(a.alert_type)], ["Host", (a) => h("span", { class: "host" }, a.hostname)], ["From", (a) => mono(a.src_ip)],
  ["Detected (UTC)", (a) => mono(time(a.detected_at))], ["Status", (a) => badge(a.status)]];

// --- pages ---

async function overview() {
  const d = await api("overview");
  const stat = (name, value, small, href, bad) => h("a", { class: `stat ${bad ? "bad" : ""}`, href: `#/${href}` }, h("span", {}, name), h("strong", {}, value), h("small", {}, small));
  const waiting = d.containment.pending_approval || 0;
  const title = head("Overview", "What was collected, what looks wrong, and what waits for a decision.");
  if (!d.events) return [title, panel(null, noLogs())];
  const chart = h("div");
  const newest = d.trend.days.at(-1).day;
  const draw = (day) => chart.replaceChildren(day ? columnsChart(Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"))
    .map((hour) => [`${hour}:00`, d.trend.hours[day].find((r) => r.hour === hour)?.n || 0]), `Events per hour on ${day}`)
    : columnsChart(d.trend.days.map((r) => [r.day.slice(5), r.n]), "Events per day"));
  draw(newest);
  return [title, syntheticNote(d.provenance), h("div", { class: "stats" },
    stat("Events", num(d.events), "collected in total", "events"), stat("Active collectors", `${d.active_collectors} of ${d.collectors.length}`, "have delivered events", "collectors"),
    stat("Detection alerts", d.alerts, "not dismissed", "alerts"), stat("Critical alerts", d.critical_alerts, "on tier 1 assets", "alerts?severity=critical", d.critical_alerts > 0),
    stat("Anomalies", d.anomalies ?? "–", d.anomalies === null ? "the model is not trained" : "time windows over the limit", d.anomalies === null ? "model" : "anomalies"),
    stat("Open incidents", d.open_incidents, "open or investigating", "incidents"),
    stat("Containment", waiting, waiting === 1 ? "waits for approval" : "wait for approval", "response", waiting > 0)),
  h("div", { class: "wide" },
    panel(null, h("div", { class: "row" }, h("h2", {}, "Event trend"), select({ "aria-label": "Day", value: newest, onchange: (e) => draw(e.target.value) },
      [["", "Every day"], ...d.trend.days.map((r) => [r.day, r.day]).reverse()])), chart, h("p", { class: "muted" }, "Hours are in UTC.")),
    panel("Alerts by severity", d.alerts ? barsList(LEVELS.map((n) => ({ label: words(n), value: d.severity[n], tone: TONE[n] }))) : empty("No alerts", "Nothing matched the rules."))),
  h("div", { class: "grid2" },
    panel("Recent alerts", d.recent_alerts.length ? table(alertColumns.filter((_, i) => i !== 3), d.recent_alerts, (a) => showAlert(a.id).catch(fail)) : empty("No alerts", "Nothing matched the rules.")),
    panel("Recent events", table(eventColumns.filter((_, i) => i !== 4), d.recent_events, (e) => showEvent(e.id).catch(fail)))),
  panel("Collector health", table([["Collector", (c) => SOURCES[c.source]], ["State", (c) => badge(c.state)], ["Events", (c) => num(c.events)], ["Bad lines", (c) => num(c.bad)], ["Last collection (UTC)", (c) => mono(time(c.last))]], d.collectors))];
}
const fail = (error) => toast(error.message, "bad");

async function collectors() {
  const d = await api("collectors");
  const file = h("input", { type: "file", required: true });
  const source = select({ value: "journal" }, Object.entries(SOURCES));
  const origin = select({ value: "" }, [["", "Choose"], ["lab", "Lab: recorded on our own lab"], ["synthetic", "Synthetic: made up"]]);
  origin.required = true;
  const year = h("input", { type: "number", min: 2000, max: 2100, placeholder: String(new Date().getFullYear()) });
  const offset = h("input", { placeholder: "+02:00", pattern: "[+\\-]\\d\\d:?\\d\\d" });
  const asset = h("input", { placeholder: "app-linux-01", maxlength: 100 });
  const send = act(async () => {
    const query = new URLSearchParams({ name: file.files[0].name, provenance: origin.value });
    if (source.value !== "windows") for (const [n, i] of Object.entries({ year, offset, asset })) if (i.value.trim()) query.set(n, i.value.trim());
    const r = await api(`collectors/${source.value}?${query}`, "POST", file.files[0]);
    toast(`${r.events} events collected, ${r.bad} bad lines, ${r.skipped} skipped`, r.events || !r.bad ? "good" : "bad");
    refresh();
  });
  const extra = h("div", { class: "fields" }, field("Year", year, "Only if the log has no year"), field("Time zone", offset, "Only if the log has none"), field("Asset", asset, "Host name, if the log does not name it"));
  source.addEventListener("change", () => { extra.hidden = source.value === "windows"; });
  return [head("Collectors", "Read log files into one common form. Exercise tags are removed before anything is stored.", button("Load synthetic samples", loadSamples)),
    h("div", { class: "cards" }, d.collectors.map((c) => h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", {}, SOURCES[c.source]), badge(c.state)),
      facts([["Events", num(c.events)], ["Files", c.files], ["Bad lines", c.bad], ["Skipped", c.skipped]]), h("small", { class: "muted" }, c.last ? `Last collection ${time(c.last)} UTC` : "No file yet")))),
    panel("Collect a log file", h("form", { onsubmit: send }, h("div", { class: "fields" }, field("Log file", file, "At most 20 MB"), field("Kind of log", source), field("Origin", origin, "Shown on every event and alert")), extra,
      h("div", { class: "actions" }, h("button", { class: "btn primary" }, "Collect")))),
    panel("Collected files", d.imports.length ? table([["Time (UTC)", (i) => mono(time(i.at))], ["File", (i) => i.name], ["Kind", (i) => SOURCES[i.source]], ["Origin", (i) => badge(i.provenance)], ["Events", (i) => num(i.events)],
      ["Skipped", (i) => i.skipped], ["Bad lines", (i) => (i.errors.length ? button(`Show ${i.bad}`, () => open(`Bad lines in ${i.name}`, i.bad > i.errors.length && note(`The first ${i.errors.length} of ${i.bad}`), h("pre", {}, i.errors.join("\n")))) : "0")]], d.imports)
      : empty("No files yet", "Collected files appear here with their bad lines."))];
}

const events = (id, start) => [head("Events", "Every normalized event with its original log line. Open one to see all of it."),
  list({ path: "events", start, columns: [...eventColumns, ["Origin", (e) => badge(e.provenance)]], onrow: (e) => showEvent(e.id).catch(fail), nothing: noLogs,
    filters: [["source", "All sources", Object.entries(SOURCES)], ["event_type", "All types", ["auth_success", "auth_failure", "sudo_command", "sudo_failure", "sudo_denied", "cron_change", "cron_execution", "systemd_change", "service_start", "outbound_connection", "network_alert", "network_traffic", "process_execution", "other"]], ["provenance", "All origins", ["lab", "synthetic"]]] })];

const alerts = (id, start) => [head("Detection alerts", "Found by the rules, by the model, or by both. Open one to see why, then dismiss it or open an incident."),
  list({ path: "alerts", start, onrow: (a) => showAlert(a.id).catch(fail),
    columns: [...alertColumns.slice(0, 2), ["Technique", (a) => a.technique], ...alertColumns.slice(2, 5), ["Found by", (a) => words(a.detector.replace("+", " and "))], ["Score", (a) => a.score.toFixed(2)], ["Origin", (a) => badge(a.provenance)], alertColumns[5]],
    filters: [["severity", "All severities", LEVELS], ["status", "All statuses", ["new", "reviewing", "incident", "dismissed"]], ["detector", "Rules and model", [["rule", "Rule only"], ["ml", "Model only"], ["rule+ml", "Rule and model"]]], ["provenance", "All origins", ["lab", "synthetic"]]],
    nothing: () => empty("No alerts", "Nothing collected so far matched a rule.") })];

const LABELS = { window_sec: "Time window (seconds)", min_services: "Different services", min_users: "Different users", min_changes: "Address changes", ignore_services: "Ignored services", ignore_sources: "Ignored source addresses", ignore_ips: "Ignored addresses" };
async function rules() {
  const found = await api("rules");
  const card = (r) => {
    const inputs = Object.entries(r.settings).map(([name, value]) => {
      const many = Array.isArray(value);
      const input = h("input", many ? { value: value.join(", ") } : { type: "number", min: 1, value, required: true });
      return [name, many, input, field(LABELS[name.replace(/^[a-z]+_/, "")] || words(name), input, many && "Separate with commas")];
    });
    return h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", {}, words(r.name)), badge(r.alerts ? "new" : "", r.alerts === 1 ? "1 alert" : `${r.alerts} alerts`)),
      h("p", { class: "muted" }, `${r.technique} ${r.technique_name}, ${r.tactic}`), h("p", {}, r.summary), h("p", {}, h("b", {}, "Needs: "), r.needs),
      r.not_checked.length > 0 && note(`Not checked for ${r.not_checked.join(" and ")} logs: these events are missing.`, "warn"),
      h("form", { onsubmit: act(async () => {
        await api("settings", "PATCH", { rules: Object.fromEntries(inputs.map(([n, many, i]) => [n, many ? i.value.split(",").map((t) => t.trim()).filter(Boolean) : Number(i.value)])) });
        toast("Saved. All events were checked again."); refresh();
      }) }, inputs.map((i) => i[3]), h("div", { class: "actions" }, h("button", { class: "btn primary" }, "Save and check again"))));
  };
  return [head("Detection rules", "A rule raises an alert when enough different values appear inside its time window. Saving checks all stored events again."), h("div", { class: "cards" }, found.map(card))];
}

async function showWindow(id) {
  const w = await api(`anomalies/${id}`);
  open("Five minutes of one source", facts([["From", mono(w.src_ip)], ["Start (UTC)", time(w.window_start)], ["Score", w.score.toFixed(3)], ["Limit", w.threshold], ["Average in training", w.base.toFixed(3)], ["Origin", badge(w.provenance)]]),
    h("p", { class: "block muted" }, "The score is the average plus everything below. A positive number moved it towards the synthetic attacks."),
    table([["Feature", (f) => words(f.name)], ["Value", (f) => Number(f.value.toFixed(3))], ["Moved the score by", (f) => `${f.move >= 0 ? "+" : "−"}${Math.abs(f.move).toFixed(3)}`]], w.features), eventLinks(w.event_ids));
}
const anomalies = () => [head("Anomaly detection", "The model scores what every source address did in five minutes. It sees 14 numbers, never addresses, names or raw logs."),
  list({ path: "anomalies", filters: [["only", "All windows", [["true", "Over the limit"]]]], onrow: (w) => showWindow(w.id).catch(fail),
    before: (d) => d.trained && h("p", { class: "muted" }, `Limit: ${d.threshold}. Change it under ML training and results.`),
    nothing: (d) => (d.trained ? empty("No windows to score", "The model needs events with a source address.") : empty("The model is not trained", "Train it first. This takes about ten seconds.", h("a", { class: "btn primary", href: "#/model" }, "Go to training"))),
    columns: [["Score", (w) => w.score.toFixed(3)], ["Result", (w) => badge(w.over ? "critical" : "ok", w.over ? "Anomaly" : "Normal")], ["From", (w) => mono(w.src_ip)], ["Start (UTC)", (w) => mono(time(w.window_start))], ["Origin", (w) => badge(w.provenance)]] })];

async function model() {
  const { info, problem, threshold } = await api("model");
  const train = button(info ? "Train again" : "Train the model", act(async () => { toast("Training on synthetic data. This takes a few seconds."); await api("model", "POST"); toast("The model is trained, tested and saved."); refresh(); }), "primary");
  const title = head("ML training and results", "A Random Forest learns to tell synthetic attacks from normal activity.", train);
  if (!info) return [title, problem && note(problem, "bad"), panel(null, empty("The model is not trained", "The rules work without it. Training uses only synthetic data that this project makes itself."))];
  const t = info.test, m = t.at_threshold;
  const limit = h("input", { type: "number", min: 0.05, max: 0.95, step: 0.05, value: threshold, required: true });
  const row = (name, p, use) => [name, p.seed, p.scenarios, p.rows, p.malicious_rows, use];
  const cell = (n, text, hit) => h("td", { class: hit && "hit" }, num(n), h("small", {}, text));
  return [title, note("All results come from synthetic data. They show that the method works on our own scenarios, not how it would do on real traffic.", "purple"),
    h("div", { class: "stats" }, [["Precision", m.precision, "alarms that were attacks"], ["Recall", m.recall, "attacks that were found"], ["F1", m.f1, "both in one number"], ["Accuracy", m.accuracy, "all windows"], ["False alarm rate", m.false_alarm_rate, "normal windows with an alarm"]]
      .map(([n, v, s]) => h("div", { class: "stat" }, h("span", {}, n), h("strong", {}, share(v)), h("small", {}, s)))),
    h("p", { class: "muted" }, `Test set, limit ${m.threshold}. Trained ${time(info.trained_at)} UTC: ${info.algorithm}.`),
    h("div", { class: "grid2 block" },
      panel("Confusion matrix (test set)", h("table", { class: "matrix" }, h("thead", {}, h("tr", {}, h("th"), h("th", { scope: "col" }, "Model: attack"), h("th", { scope: "col" }, "Model: normal"))),
        h("tbody", {}, h("tr", {}, h("th", { scope: "row" }, "Attack"), cell(m.tp, "found", true), cell(m.fn, "missed")), h("tr", {}, h("th", { scope: "row" }, "Normal"), cell(m.fp, "false alarms"), cell(m.tn, "correctly quiet", true))))),
      panel("Three separate sets", table([["Set", (r) => r[0]], ["Seed", (r) => r[1]], ["Scenarios", (r) => r[2]], ["Windows", (r) => r[3]], ["Attack windows", (r) => r[4]], ["Used for", (r) => r[5]]],
        [row("Training", info.training, "Learning"), row("Validation", info.validation, "Suggesting the limit"), row("Test", t, "Final numbers")]), h("p", { class: "muted" }, "A scenario is only ever in one set. Kerberoasting and ARP spoofing are not part of these numbers: the model has no feature for them, the rules look for them."))),
    h("div", { class: "grid2" },
      panel("Precision and recall by limit (validation set)", linesChart(info.validation.sweep, [["precision", "Precision", "first"], ["recall", "Recall", "second"]], threshold),
        h("details", {}, h("summary", {}, "Show as a table"), table([["Limit", (r) => r.threshold], ["Precision", (r) => share(r.precision)], ["Recall", (r) => share(r.recall)], ["F1", (r) => share(r.f1)]], info.validation.sweep))),
      panel("Most used features", barsList(Object.entries(info.feature_importance).sort((a, b) => b[1] - a[1]).map(([n, v]) => ({ label: words(n), value: v, text: share(v) }))))),
    panel("Anomaly limit", h("p", {}, `A window with at least this score becomes an anomaly. The validation set suggests ${info.suggested_threshold} (best F1). A lower limit finds more and raises more false alarms.`),
      h("form", { onsubmit: act(async () => { await api("settings", "PATCH", { ml_threshold: Number(limit.value) }); toast("Saved. All events were checked again."); refresh(); }) },
        h("div", { class: "fields" }, field("Limit", limit, "0.05 to 0.95")), h("div", { class: "actions" }, h("button", { class: "btn primary" }, "Save and check again"))))];
}

// The shared API counts a simulation as "not contained yet", because nothing was changed.
const simulated = (c) => c.action.endsWith("(dry run)");
const contained = (i) => (simulated(i.containment) ? badge("dry_run", "Simulated") : badge(i.containment.status));
const incidents = (id, start) => (id ? incident(id) : [head("Incidents", "Opened from an alert. Each one keeps its evidence, its decisions and its history."),
  list({ path: "incidents", start, onrow: (i) => go(`#/incidents/${i.id}`), filters: [["status", "All statuses", ["open", "investigating", "resolved", "false_positive"]], ["severity", "All severities", LEVELS]],
    columns: [["Opened (UTC)", (i) => mono(time(i.created_at))], ["Severity", (i) => badge(i.severity)], ["Incident", (i) => words(i.alert_type)], ["Technique", (i) => i.mitre_attack_id], ["Host", (i) => i.hostname], ["Containment", contained], ["Status", (i) => badge(i.status)], ["Shared API", (i) => badge(i.sync)]],
    nothing: () => empty("No incidents", "Open an alert and choose “Open an incident”.", h("a", { class: "btn primary", href: "#/alerts" }, "Go to alerts")) })]);

async function incident(id) {
  const i = await api(`incidents/${id}`), d = i.data;
  const closed = !["open", "investigating"].includes(i.status);
  const move = (status) => (text) => api(`incidents/${id}`, "PATCH", { status, note: text }).then(() => { toast("Incident updated"); refresh(); });
  const minutes = (s) => (s === null ? "–" : `${(s / 60).toFixed(1)} min`);
  return [h("p", {}, link("#/incidents", "All incidents")), head(`${words(d.alert_type)} on ${i.hostname}`, `Incident ${id}`,
    i.status === "open" && button("Start investigation", () => ask("Start the investigation", "The incident moves to “investigating”.", "Start", false, move("investigating")), "primary"),
    !closed && [button("Resolve", () => ask("Resolve this incident", "Write what was found and done. A closed incident cannot be opened again.", "Resolve", true, move("resolved"))),
      button("False positive", () => ask("Close as a false positive", "Requests that still wait are rejected.", "Close", true, move("false_positive")))],
    button(i.sync === "not sent" ? "Send to the shared API" : "Send again", act(async () => { const r = await api(`incidents/${id}/send`, "POST"); toast(`Shared API: ${r.result}`); refresh(); }))),
  panel("Status", facts([["Status", badge(i.status)], ["Severity", badge(i.severity)], ["Technique", d.mitre_attack_id], ["Score", d.confidence.toFixed(2)], ["Detected (UTC)", time(d.detected_at)], ["Contained (UTC)", time(d.contained_at)], ["Closed (UTC)", time(d.resolved_at)],
    ["Time to detect", minutes(d.mttd_sec)], ["Time to contain", minutes(d.mttc_sec)], ["Time to resolve", minutes(d.mttr_sec)], ["Exercise run", d.exercise_run_id], ["Shared API", badge(i.sync)]]), i.note && h("p", { class: "block" }, h("b", {}, "Note: "), i.note)),
  panel("Response", simulated(d.containment) && note("The response was simulated: nothing was changed on any system, so the shared API still counts this incident as not contained."), i.requests.length ? requestTable(i.requests) : empty("No automatic action fits", d.containment.action)),
  h("div", { class: "grid2" }, panel("Why", h("p", {}, d.xai_explanation.rationale), h("h3", { class: "block" }, "What counted most"), barsList(d.xai_explanation.top_features.map((f) => ({ label: f.name, value: Math.abs(f.contribution), text: f.contribution.toFixed(2) })))),
    panel("Brief", h("pre", {}, i.brief))),
  panel("Evidence", h("p", { class: "muted" }, "Copied when the incident was opened. Each line is checked against its SHA-256 hash."), evidenceTable(i.evidence)),
  panel("History", table([["Time (UTC)", (r) => mono(time(r.at))], ["Who", (r) => r.name], ["What", (r) => words(r.action.replace(".", " "))], ["Detail", (r) => r.detail || "–"]], i.history))];
}

const decide = (r, approve) => () => ask(approve ? "Approve this action" : "Reject this action", approve
  ? `${words(r.kind)}: ${r.target}. This is a simulation. The commands are recorded, not run.` : `${words(r.kind)}: ${r.target}`, approve ? "Approve (simulated)" : "Reject", !approve,
async (text) => { const done = await api(`requests/${r.request_id}/decision`, "POST", { approve, reason: text }); toast(`${words(done.status)}: ${done.result || done.decision}`, done.status === "failed" ? "bad" : "good"); refresh(); });
const showRequest = (r) => open(`${words(r.kind)}: ${r.target}`, facts([["Status", badge(r.status)], ["Tier", r.tier], ["Decision", r.decision], ["Driver", r.driver], ["Score", r.confidence.toFixed(2)], ["Decided by", r.approver || "–"], ["Last change (UTC)", time(r.at)]]),
  h("div", { class: "block" }, h("h3", {}, "Why"), h("p", {}, r.reason)), h("div", { class: "block" }, h("h3", {}, "Planned commands (not run)"), h("pre", {}, r.commands.map((c) => (Array.isArray(c) ? c.join(" ") : c)).join("\n") || "–")), h("div", { class: "block" }, h("h3", {}, "Result"), h("p", {}, r.result || "–")));
const requestTable = (rows) => table([["Action", (r) => words(r.kind)], ["Target", (r) => mono(r.target)], ["Tier", (r) => r.tier], ["Driver", (r) => r.driver], ["Status", (r) => badge(r.status)], ["Decided by", (r) => r.approver || "–"],
  ["", (r) => h("div", { class: "row" }, button("Details", () => showRequest(r)), r.status === "pending_approval" && [button("Approve", decide(r, true), "primary"), button("Reject", decide(r, false), "danger")])]], rows);

async function response() {
  const rows = await api("requests"), waiting = rows.filter((r) => r.status === "pending_approval");
  return [head("Response and containment", "Every action is a request first. Tier 1 and 2 assets always need a person; protected systems can never be a target."),
    note("Simulation only. This application records the commands and never changes a firewall, an account or a host."),
    panel(`Waiting for a decision (${waiting.length})`, waiting.length ? requestTable(waiting) : empty("Nothing waits", "New requests appear when an incident is opened.")),
    panel("Decided", rows.length > waiting.length ? requestTable(rows.filter((r) => r.status !== "pending_approval")) : empty("No decisions yet", "Approved, rejected and failed actions stay here."))];
}

const evidenceTable = (rows) => table([["Time (UTC)", (e) => mono(time(e.timestamp_utc))], ["Source", (e) => SOURCES[e.source] || e.source], ["Raw log", (e) => h("code", {}, e.raw_log.slice(0, 160), e.raw_log.length > 160 && "…")], ["SHA-256", (e) => mono(`${e.sha256.slice(0, 12)}…`)], ["Check", (e) => badge(e.intact ? "ok" : "problem", e.intact ? "Intact" : "Changed")]], rows,
  (e) => open("Evidence", facts([["Incident", link(`#/incidents/${e.incident_id}`, e.incident_id)], ["Time (UTC)", time(e.timestamp_utc)], ["SHA-256", mono(e.sha256)]]), h("pre", {}, e.raw_log)));
const evidence = () => {
  const box = list({ path: "evidence", nothing: () => empty("No evidence yet", "The log lines behind an alert are copied here when an incident is opened."),
    before: (d) => d.changed > 0 && note(`${d.changed} lines do not match their hash any more.`, "bad"), render: evidenceTable });
  return [head("Evidence", "The exact log lines kept for every incident, with a hash that shows a later change."), box];
};

async function health() {
  const rows = await api("health");
  return [head("System health", "Checked now.", button("Check again", refresh)), h("div", { class: "cards" }, rows.map((r) => h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", {}, r.name), badge(r.state, { ok: "OK", problem: "Problem", off: "Not in use" }[r.state])), h("p", { class: "muted" }, r.text)))),
    h("h2", { class: "block" }, "Audit log"), h("p", { class: "muted" }, "Every change made in this application, newest first."),
    list({ path: "audit", search: false, nothing: () => empty("Nothing yet", "Changes appear here."), columns: [["Time (UTC)", (r) => mono(time(r.at))], ["Who", (r) => r.name], ["Role", (r) => words(r.role)], ["What", (r) => words(r.action.replace(".", " "))], ["Target", (r) => r.target], ["Detail", (r) => r.detail || "–"]] })];
}

async function settings() {
  const s = await api("settings");
  return [head("Settings", "How this application is set up."), panel("Detection", h("p", {}, "Rule limits are changed under ", link("#/rules", "Detection rules"), " and the anomaly limit under ", link("#/model", "ML training and results"), "."),
    table([["Setting", (r) => words(r[0])], ["Now", (r) => String(r[1]) || "none"], ["Default", (r) => String(r[2]) || "none"]], [...Object.entries(s.rules).map(([n, v]) => [n, v, s.defaults[n]]), ["anomaly_limit", s.ml_threshold, s.ml_threshold_default]]),
    h("div", { class: "actions" }, button("Restore the defaults", () => ask("Restore the defaults", "All rule limits and the anomaly limit go back to their defaults, and all events are checked again.", "Restore", false,
      async () => { await api("settings", "PATCH", { rules: s.defaults, ml_threshold: s.ml_threshold_default }); toast("Defaults restored"); refresh(); })))),
  panel("Protected from response", h("p", { class: "muted" }, "No approval can make these a target. They are set in the code and in BLUE_PROTECTED_IPS."), facts([["Hosts", s.protected_hosts.join(", ")], ["Addresses", s.protected_ips.join(", ") || "–"], ["Accounts", s.protected_users.join(", ")], ["Automatic response from score", s.auto_confidence]])),
  panel("System", h("p", { class: "muted" }, "These are set when the server starts. Keys are never shown."), facts([["Shared API", s.shared_url || "not configured"], ["Data folder", mono(s.data_folder)], ["Response mode", "simulation only"]]))];
}

export const pages = {
  overview: { name: "Overview", show: overview }, collectors: { name: "Collectors", show: collectors }, events: { name: "Events", show: events },
  alerts: { name: "Detection alerts", show: alerts }, rules: { name: "Detection rules", show: rules }, anomalies: { name: "Anomaly detection", show: anomalies },
  model: { name: "ML training and results", show: model }, incidents: { name: "Incidents", show: incidents }, response: { name: "Response and containment", show: response },
  evidence: { name: "Evidence", show: evidence }, health: { name: "System health", show: health }, settings: { name: "Settings", show: settings },
};
