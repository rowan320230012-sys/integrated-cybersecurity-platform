"""What the web application does. It only connects the Blue modules; detection and response rules stay there.

Nothing here can change a firewall, an account or a host: the Responder is always created with live=False.
"""
import hashlib
import json
import sys
from collections import Counter
from dataclasses import asdict, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import httpx
import sklearn

from blue.anomaly import pipeline
from blue.anomaly.dataset import WINDOW
from blue.anomaly.explain import contributions
from blue.anomaly.features import FeatureRow, extract_features
from blue.collectors import collect
from blue.detection import Config
from blue.detection.rules import RULES
from blue.response import guard
from blue.response.gate import AUTO_CONFIDENCE, PENDING, Request, Responder, recommend
from blue.response.incidents import apply_decision, build, send
from blue.schema import Event, LogSource, Provenance
from blue.triage import Detection, analyze
from blue.triage.analyze import ML_THRESHOLD
from blue.triage.brief import write_brief
from blue.triage.knowledge import technique
from blue.web.store import Store
from blue.windows_adapter import to_events
from blue.windows_collector.collector import collect_text
from blue.windows_collector.inputs import host_assets
from blue.windows_collector.parser import decode
from shared.models.incident import Containment, Explanation, Incident
from shared.services.asset_registry import load_assets

MAX_EVENTS = 100_000
ROOT = Path(__file__).resolve().parents[1]
SAMPLES = [(LogSource.AUTH, "samples/auth.log"), (LogSource.AUTH, "samples/spray_burst.log"),
           (LogSource.SYSLOG, "samples/syslog.log"), (LogSource.AUDITD, "samples/audit.log"),
           (LogSource.SURICATA, "samples/eve.json"), (LogSource.SURICATA, "samples/tunnel_and_arp.json"),
           (LogSource.FIREWALL, "samples/firewall.log"),
           (LogSource.WINDOWS, "windows_collector/samples/synthetic_events.xml")]
SEVERITIES = ("critical", "high", "medium", "low")
OPEN = ("open", "investigating")


class Problem(Exception):
    """Something the user can fix. The text is shown to them."""

    def __init__(self, status: int, text: str):
        super().__init__(text)
        self.status, self.text = status, text


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc(moment: datetime) -> str:
    """One fixed form, so that text order is time order."""
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def severity(tier: int, detector: str) -> str:
    """Our rule: the tier of the asset gives the level. One level higher if a rule and the model agree."""
    return SEVERITIES[max(0, tier - 1 - (detector == "rule+ml"))]


class Service:
    def __init__(self, folder: Path, shared_url: str = "", shared_key: str = ""):
        self.folder, self.shared_url, self.shared_key = folder, shared_url, shared_key
        self.store = Store(folder)
        self.responder = Responder(folder / "actions.jsonl", live=False)
        self.trained, self.model_problem = None, ""
        if (folder / "model" / pipeline.INFO_FILE).exists():
            try:
                self.trained = pipeline.load(folder / "model")
            except (OSError, ValueError) as problem:
                self.model_problem = str(problem)

    def audit(self, who: dict, action: str, target: str, detail: str = "") -> None:
        self.store.insert("audit", {"at": now(), "role": who["role"], "name": who["name"], "action": action,
                                    "target": target, "detail": detail})

    # --- settings ---

    def config(self) -> Config:
        return Config(**self.store.setting("detection", {}))

    def threshold(self) -> float:
        return self.store.setting("ml_threshold", ML_THRESHOLD)

    def change_settings(self, who: dict, detection: dict | None, threshold: float | None) -> None:
        with self.store.lock, self.store.db:
            if detection is not None:
                known = {f.name for f in fields(Config)}
                if unknown := set(detection) - known:
                    raise Problem(422, f"unknown setting: {', '.join(sorted(unknown))}")
                try:
                    config = Config(**(asdict(self.config()) | detection))
                except ValueError as problem:
                    raise Problem(422, str(problem)) from None
                self.store.set("detection", asdict(config))
            if threshold is not None:
                self.store.set("ml_threshold", threshold)
            self.audit(who, "settings.change", "detection", json.dumps({"rules": detection, "ml_threshold": threshold}))
            self.analyze()

    # --- collection ---

    def add_logs(self, who: dict, data: bytes, source: LogSource, name: str, provenance: Provenance,
                 year: int | None = None, offset: timezone | None = None, asset: str | None = None,
                 then_analyze: bool = True) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        with self.store.lock, self.store.db:
            if self.store.one("SELECT id FROM imports WHERE sha256 = ? AND source = ?", digest, source.value):
                raise Problem(409, f"{name} was collected before. Its events are not added twice.")
            skipped = 0
            try:
                if source is LogSource.WINDOWS:
                    hosts = host_assets()
                    found = collect_text(decode(data), {n: a["ip"] for n, a in hosts.items()},
                                         {n: a["asset_id"] for n, a in hosts.items()})
                    events, skipped = to_events(found.events, provenance), found.skipped
                    errors = list(found.errors)
                else:
                    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
                    found = collect(text.split("\n"), source, provenance, year, offset, asset)
                    events = found.events
                    errors = [f"line {e.line_number}: {e.reason}" for e in found.errors]
            except ValueError as problem:
                raise Problem(422, str(problem)) from None
            if not events and not errors and not skipped:
                raise Problem(422, f"{name} has no log lines")
            if self.store.count("SELECT count(*) FROM events") + len(events) > MAX_EVENTS:
                raise Problem(413, f"this application keeps at most {MAX_EVENTS} events; use a new data folder")
            number = self.store.insert("imports", {
                "at": now(), "source": source.value, "name": name, "provenance": provenance.value, "sha256": digest,
                "events": len(events), "bad": len(errors), "skipped": skipped, "errors": json.dumps(errors[:50]),
                "run_ids": json.dumps(sorted({run for tags in found.tags for run in tags.run_ids}))})
            for event in events:
                row = event.model_dump(mode="json")
                row["timestamp_utc"] = _utc(event.timestamp_utc)
                row["attributes"] = json.dumps(row["attributes"])
                self.store.insert("events", {"import_id": number, **row})
            self.audit(who, "logs.collect", name, f"{source.value}, {len(events)} events, {len(errors)} bad lines")
            if then_analyze:
                self.analyze()
        return {"name": name, "source": source.value, "events": len(events), "bad": len(errors), "skipped": skipped,
                "errors": errors[:10]}

    def add_samples(self, who: dict) -> list[dict]:
        results = []
        with self.store.lock:
            for source, name in SAMPLES:
                try:
                    results.append(self.add_logs(who, (ROOT / name).read_bytes(), source, Path(name).name,
                                                 Provenance.SYNTHETIC, 2026, timezone.utc, then_analyze=False))
                except Problem as problem:
                    if problem.status != 409:
                        raise
            if not results:
                raise Problem(409, "The synthetic samples were collected before.")
            with self.store.db:
                self.analyze()
        return results

    # --- detection ---

    def _events(self) -> list[Event]:
        columns = ", ".join(Event.model_fields)
        rows = self.store.all(f"SELECT {columns} FROM events ORDER BY timestamp_utc, id")
        return [Event(**{**row, "attributes": json.loads(row["attributes"])}) for row in rows]

    def analyze(self) -> None:
        """Look at all events again, lab and synthetic apart. What people decided about an alert is kept."""
        events, notes, found = self._events(), {}, []
        model = self.trained.model if self.trained else None
        self.store.db.execute("DELETE FROM windows")
        for provenance in Provenance:
            part = [e for e in events if e.provenance is provenance]
            if not part:
                continue
            detections, notes[provenance.value] = analyze(part, model, self.config(), self.threshold())
            found += [(provenance, d) for d in detections]
            if model is not None:
                rows = extract_features(part, WINDOW)
                for row, score in zip(rows, pipeline.malicious_scores(model, rows)):
                    self.store.insert("windows", {
                        "src_ip": row.src_ip, "window_start": _utc(row.window_start), "provenance": provenance.value,
                        "score": score, "features": json.dumps(row.values)})
        self.store.db.execute("UPDATE alerts SET current = 0")
        for provenance, detection in found:
            self._save_alert(provenance, detection)
        self.store.db.execute("DELETE FROM alerts WHERE current = 0 AND status = 'new'")
        self.store.set("last_analysis", {"at": now(), "events": len(events), "notes": notes})

    def _save_alert(self, provenance: Provenance, d: Detection) -> None:
        asset = load_assets()[d.asset_id]
        first = _utc(d.first_event_at)
        key = str(UUID(bytes=hashlib.sha256("|".join(map(str, (
            d.alert_type, d.mitre_technique, d.asset_id, d.src_ip, first, provenance.value))).encode()).digest()[:16],
            version=4))
        row = {"id": key, "alert_type": d.alert_type, "detector": d.detector, "technique": d.mitre_technique,
               "severity": severity(asset.criticality_tier, d.detector), "hostname": asset.hostname,
               "tier": asset.criticality_tier, "src_ip": d.src_ip, "score": d.confidence, "first_event_at": first,
               "detected_at": _utc(d.detected_at), "provenance": provenance.value, "current": 1,
               "data": json.dumps({
                   "asset_id": str(d.asset_id), "explanation": d.explanation.model_dump(mode="json"),
                   "users": list(d.users), "next_steps": list(d.next_steps), "matched": list(d.matched)})}
        old = self.store.one("SELECT status FROM alerts WHERE id = ?", key)
        if old and old["status"] == "incident":       # the incident describes what was known when it was opened
            self.store.db.execute("UPDATE alerts SET current = 1 WHERE id = ?", (key,))
        elif old:
            self.store.db.execute(f"UPDATE alerts SET {', '.join(f'{n} = ?' for n in row)} WHERE id = ?",
                                  (*row.values(), key))
        else:
            self.store.insert("alerts", row)

    def alert(self, key: str) -> dict:
        row = self.store.one("SELECT * FROM alerts WHERE id = ?", key)
        if row is None:
            raise Problem(404, "This alert does not exist. A change of the settings may have removed it.")
        data = json.loads(row.pop("data"))
        incident = self.store.one("SELECT id FROM incidents WHERE alert_id = ?", key)
        note = technique(row["technique"])
        return {**row, **data, "technique_name": note["name"], "tactic": note["tactic"],
                "incident_id": incident["id"] if incident else None, "event_ids": self._event_ids(data["matched"])}

    def _event_ids(self, matched: list[dict]) -> list[int]:
        """The stored events behind an alert."""
        ids = []
        for raw in dict.fromkeys(e["raw_log"] for e in matched):
            ids += [r["id"] for r in self.store.all("SELECT id FROM events WHERE raw_log = ?", raw)]
        return sorted(ids)

    def review_alert(self, who: dict, key: str, status: str, note: str) -> None:
        with self.store.lock, self.store.db:
            if self.alert(key)["status"] == "incident":
                raise Problem(409, "This alert belongs to an incident. Change the incident instead.")
            if status == "dismissed" and not note.strip():
                raise Problem(422, "Write why this alert is dismissed.")
            self.store.db.execute("UPDATE alerts SET status = ?, note = ? WHERE id = ?", (status, note.strip(), key))
            self.audit(who, f"alert.{status}", key, note.strip())

    # --- model ---

    def train(self, who: dict) -> None:
        with self.store.lock:
            trained = pipeline.run()
            pipeline.save(trained, self.folder / "model")
            self.trained, self.model_problem = trained, ""
            with self.store.db:
                self.audit(who, "model.train", "random forest", f"trained at {trained.info['trained_at']}")
                self.analyze()

    def window(self, number: int) -> dict:
        row = self.store.one("SELECT * FROM windows WHERE id = ?", number)
        if row is None or self.trained is None:
            raise Problem(404, "This time window does not exist any more. Open the list again.")
        values = json.loads(row["features"])
        start = datetime.fromisoformat(row["window_start"])
        base, moves = contributions(self.trained.model, FeatureRow(
            row["src_ip"], start, Provenance(row["provenance"]), values))
        ids = self.store.all("SELECT id FROM events WHERE src_ip = ? AND provenance = ? AND timestamp_utc >= ? "
                             "AND timestamp_utc < ? ORDER BY timestamp_utc", row["src_ip"], row["provenance"],
                             row["window_start"], _utc(start + timedelta(seconds=WINDOW)))
        return {**row, "features": [{"name": n, "value": values[n], "move": moves[n]}
                                    for n in sorted(moves, key=lambda n: -abs(moves[n]))],
                "base": base, "threshold": self.threshold(), "event_ids": [r["id"] for r in ids]}

    # --- incidents and response ---

    def _detection(self, alert: dict) -> Detection:
        return Detection(
            alert_type=alert["alert_type"], detector=alert["detector"], mitre_technique=alert["technique"],
            confidence=alert["score"], explanation=alert["explanation"], asset_id=UUID(alert["asset_id"]),
            first_event_at=datetime.fromisoformat(alert["first_event_at"]),
            detected_at=datetime.fromisoformat(alert["detected_at"]), src_ip=alert["src_ip"],
            users=tuple(alert["users"]), provenance=(alert["provenance"],), next_steps=tuple(alert["next_steps"]))

    def open_incident(self, who: dict, key: str) -> str:
        """Keep the evidence, ask for the recommended actions and write the brief."""
        with self.store.lock, self.store.db:
            alert = self.alert(key)
            if alert["incident_id"]:
                raise Problem(409, "This alert already has an incident.")
            if alert["status"] == "dismissed":
                raise Problem(409, "This alert was dismissed. Reopen it first.")
            alert["explanation"] = Explanation.model_validate(alert["explanation"])
            detection = self._detection(alert)
            # The run ID joins only now, after detection, and only if it is certain (DEP-02).
            marks = ",".join("?" * len(alert["event_ids"]))
            runs = {run for row in self.store.all(
                f"SELECT DISTINCT i.run_ids FROM imports i JOIN events e ON e.import_id = i.id WHERE e.id IN ({marks})",
                *alert["event_ids"]) for run in json.loads(row["run_ids"])}
            run_id = UUID(runs.pop()) if len(runs) == 1 else None
            name = str(build(detection, None, run_id).incident_id)
            requests = [self.responder.request(action, detection, name) for action in recommend(detection)]
            incident = build(detection, requests[0] if requests else None, run_id)
            self.store.insert("incidents", {
                "id": name, "alert_id": key, "created_at": now(), "status": "open", "severity": alert["severity"],
                "hostname": alert["hostname"], "brief": write_brief(detection).text,
                "data": incident.model_dump_json()})
            for event in alert["matched"]:
                self.store.insert("evidence", {
                    "incident_id": name, "timestamp_utc": event["timestamp_utc"],
                    "source": event.get("source", "windows"), "raw_log": event["raw_log"],
                    "sha256": _hash(event["raw_log"])})
            self.store.db.execute("UPDATE alerts SET status = 'incident' WHERE id = ?", (key,))
            self.audit(who, "incident.open", name, f"{alert['alert_type']} on {alert['hostname']}")
        return name

    def _incident_row(self, key: str) -> dict:
        row = self.store.one("SELECT * FROM incidents WHERE id = ?", key)
        if row is None:
            raise Problem(404, "This incident does not exist.")
        return row

    def incident(self, key: str) -> dict:
        row = self._incident_row(key)
        sent = row.pop("sent_data")
        return {**row, "sync": self._sync(row["data"], sent), "data": json.loads(row["data"]),
                "requests": [asdict(r) for r in self.responder.requests.values() if r.incident_id == key],
                "evidence": self.evidence(key),
                "history": self.store.all(
                    "SELECT at, name, action, detail FROM audit WHERE target = ? ORDER BY id", key)}

    @staticmethod
    def _sync(data: str, sent: str | None) -> str:
        return "not sent" if sent is None else "sent" if sent == data else "changed since sent"

    def evidence(self, incident: str | None = None) -> list[dict]:
        """`intact` compares the stored text with its hash, so a later change in the database is visible."""
        rows = self.store.all("SELECT * FROM evidence WHERE ?1 IS NULL OR incident_id = ?1 ORDER BY id", incident)
        return [{**row, "intact": _hash(row["raw_log"]) == row["sha256"]} for row in rows]

    def move_incident(self, who: dict, key: str, status: str, note: str) -> None:
        with self.store.lock, self.store.db:
            row = self._incident_row(key)
            if row["status"] not in OPEN:
                raise Problem(409, f"This incident is closed ({row['status'].replace('_', ' ')}).")
            incident = Incident.model_validate_json(row["data"])
            if status not in OPEN:
                if not note.strip():
                    raise Problem(422, "Write how the incident was closed.")
                waiting = [r for r in self.responder.requests.values()
                           if r.incident_id == key and r.status == PENDING]
                if status == "resolved" and waiting:
                    raise Problem(409, "Decide the waiting response requests first.")
                data = incident.model_dump(mode="json")
                data["resolved_at"] = now()
                for request in waiting:
                    self.responder.reject(request.request_id, who["name"], f"false positive: {note.strip()}")
                if status == "false_positive":
                    data["containment"] = Containment(action="none (false positive)", status="rejected",
                                                      approved_by=who["name"],
                                                      tier=incident.containment.tier).model_dump(mode="json")
                try:
                    incident = Incident.model_validate(data)
                except ValueError:
                    raise Problem(422, "The log time of this incident is later than this computer's clock.") from None
                incident = incident.model_copy(update={
                    "mttr_sec": (incident.resolved_at - incident.detected_at).total_seconds()})
            self.store.db.execute("UPDATE incidents SET status = ?, note = ?, data = ? WHERE id = ?",
                                  (status, note.strip() or row["note"], incident.model_dump_json(), key))
            self.audit(who, f"incident.{status}", key, note.strip())

    def decide(self, who: dict, request_id: str, approve: bool, reason: str) -> Request:
        with self.store.lock, self.store.db:
            old = self.responder.requests.get(request_id)
            if old is None:
                raise Problem(404, "This response request does not exist.")
            row = self._incident_row(old.incident_id)
            try:
                request = (self.responder.approve(request_id, who["name"]) if approve
                           else self.responder.reject(request_id, who["name"], reason))
            except ValueError as problem:
                raise Problem(409 if old.status != PENDING else 422, str(problem)) from None
            incident = Incident.model_validate_json(row["data"])
            if incident.containment.action.split(" (")[0] == f"{request.kind} {request.target}":
                self.store.db.execute("UPDATE incidents SET data = ? WHERE id = ?",
                                      (apply_decision(incident, request).model_dump_json(), row["id"]))
            self.audit(who, "response.approve" if approve else "response.reject", row["id"],
                       f"{request.kind} {request.target}: {request.status}. {reason}".strip())
        return request

    def send_incident(self, who: dict, key: str) -> str:
        """Give the incident to the shared API, which tells GRC."""
        if not self.shared_url:
            raise Problem(409, "No shared API is configured. Set BLUE_SHARED_API_URL and start again.")
        with self.store.lock:
            row = self._incident_row(key)
            try:
                result = send(Incident.model_validate_json(row["data"]), self.shared_url, self.shared_key)
            except httpx.HTTPStatusError as problem:
                raise Problem(502, f"The shared API refused it ({problem.response.status_code}): "
                                   f"{problem.response.text[:300]}") from None
            except (httpx.HTTPError, ValueError) as problem:
                raise Problem(502, f"The shared API was not reached: {problem or type(problem).__name__}") from None
            with self.store.db:
                self.store.db.execute("UPDATE incidents SET sent_data = ?, sent_at = ? WHERE id = ?",
                                      (row["data"], now(), key))
                self.audit(who, "incident.send", key, result)
        return result

    # --- views ---

    def collectors(self) -> list[dict]:
        """One line per kind of log. "active" means that it has delivered events."""
        result = []
        for source in LogSource:
            row = self.store.one("SELECT count(*) AS files, coalesce(sum(events), 0) AS events, "
                                 "coalesce(sum(bad), 0) AS bad, coalesce(sum(skipped), 0) AS skipped, max(at) AS last "
                                 "FROM imports WHERE source = ?", source.value)
            total = row["events"] + row["bad"]
            state = ("not used" if not row["files"] else "failing" if not row["events"] else
                     "check bad lines" if row["bad"] / total > 0.1 else "active")
            result.append({"source": source.value, **row, "state": state})
        return result

    def rules(self) -> list[dict]:
        config, values = self.config(), asdict(self.config())
        prefixes = {"kerberoasting": "kerberoast_", "password_spraying": "spray_", "arp_spoofing": "arp_"}
        counts = Counter(r["alert_type"] for r in self.store.all("SELECT alert_type FROM alerts WHERE current = 1"))
        notes = self.store.setting("last_analysis", {"notes": {}})["notes"]
        result = []
        for rule in RULES:
            window, minimum = rule.limits(config)
            note = technique(rule.technique)
            result.append({
                "name": rule.name, "technique": rule.technique, "technique_name": note["name"],
                "tactic": note["tactic"],
                "summary": note["summary"], "needs": rule.needs, "window_sec": window, "threshold": minimum,
                "alerts": counts[rule.name],
                "not_checked": sorted(p for p, lines in notes.items()
                                      if any(line.startswith(f"{rule.name}: not checked") for line in lines)),
                "settings": {n: v for n, v in values.items() if n.startswith(prefixes[rule.name])}})
        return result

    def overview(self) -> dict:
        s = self.store
        statuses = Counter(r.status for r in self.responder.requests.values())
        alerts = s.all("SELECT severity, status FROM alerts WHERE current = 1 AND status != 'dismissed'")
        return {
            "events": s.count("SELECT count(*) FROM events"),
            "active_collectors": sum(c["events"] > 0 for c in self.collectors()), "collectors": self.collectors(),
            "alerts": len(alerts), "critical_alerts": sum(a["severity"] == "critical" for a in alerts),
            "severity": {name: sum(a["severity"] == name for a in alerts) for name in SEVERITIES},
            "anomalies": (s.count("SELECT count(*) FROM windows WHERE score >= ?", self.threshold())
                          if self.trained else None),
            "open_incidents": s.count("SELECT count(*) FROM incidents WHERE status IN ('open', 'investigating')"),
            "containment": dict(statuses), "trend": self._trend(),
            "provenance": {r["provenance"]: r["n"] for r in s.all(
                "SELECT provenance, count(*) AS n FROM events GROUP BY provenance")},
            "recent_events": s.all("SELECT id, timestamp_utc, source, event_type, hostname, src_ip, user FROM events "
                                   "ORDER BY timestamp_utc DESC, id DESC LIMIT 6"),
            "recent_alerts": s.all("SELECT id, alert_type, severity, hostname, src_ip, detected_at, status FROM alerts "
                                   "WHERE current = 1 ORDER BY detected_at DESC LIMIT 6")}

    def _trend(self) -> dict:
        """Events per hour of the newest day that has events, and the total of every day."""
        days = self.store.all("SELECT substr(timestamp_utc, 1, 10) AS day, count(*) AS n FROM events "
                              "GROUP BY day ORDER BY day DESC LIMIT 14")
        return {"days": days[::-1], "hours": {row["day"]: self.store.all(
            "SELECT substr(timestamp_utc, 12, 2) AS hour, count(*) AS n FROM events WHERE substr(timestamp_utc, 1, 10) "
            "= ? GROUP BY hour ORDER BY hour", row["day"]) for row in days}}

    def health(self) -> list[dict]:
        def line(name: str, ok: bool | None, text: str) -> dict:
            return {"name": name, "state": "off" if ok is None else "ok" if ok else "problem", "text": text}

        try:
            damage = self.store.one("PRAGMA quick_check")["quick_check"]
            database = line("Database", damage == "ok", f"{self.store.path.name}: {damage}")
        except Exception as problem:  # a broken file must show here, not as an error page
            database = line("Database", False, type(problem).__name__)
        broken = sum(not row["intact"] for row in self.evidence())
        last = self.store.setting("last_analysis", None)
        info = self.trained.info if self.trained else None
        return [
            database,
            line("Evidence", not broken, f"{broken} changed" if broken else "every stored line matches its hash"),
            line("Detection", True if last else None,
                 f"last run {last['at']}, {last['events']} events" if last else "no logs collected yet"),
            line("Model", True if info else False if self.model_problem else None,
                 f"trained {info['trained_at']}" if info else self.model_problem or "not trained yet"),
            line("Response", not self.responder.damaged,
                 f"unreadable lines in {self.responder.log.name}: {self.responder.damaged}" if self.responder.damaged
                 else "simulation only: this application cannot change a firewall, account or host"),
            self._shared_health(),
            line("Versions", True, f"Python {sys.version.split()[0]}, scikit-learn {sklearn.__version__}")]

    def _shared_health(self) -> dict:
        name = "Shared API"
        if not self.shared_url:
            return {"name": name, "state": "off", "text": "not configured; Blue works without it"}
        try:
            reply = httpx.get(f"{self.shared_url.rstrip('/')}/api/v1/me", headers={"X-API-Key": self.shared_key},
                              timeout=4)
        except (httpx.HTTPError, ValueError) as problem:
            return {"name": name, "state": "problem",
                    "text": f"{self.shared_url} not reached ({type(problem).__name__})"}
        if reply.status_code != 200:
            return {"name": name, "state": "problem", "text": f"answered {reply.status_code}: check BLUE_API_KEY"}
        return {"name": name, "state": "ok", "text": f"{self.shared_url}, role {reply.json().get('role')}"}

    def settings(self) -> dict:
        return {"rules": asdict(self.config()), "defaults": asdict(Config()), "ml_threshold": self.threshold(),
                "ml_threshold_default": ML_THRESHOLD, "auto_confidence": AUTO_CONFIDENCE,
                "protected_hosts": sorted(guard.PROTECTED_HOSTS), "protected_ips": sorted(guard._protected_ips()),
                "protected_users": sorted(guard.PROTECTED_USERS), "shared_url": self.shared_url,
                "data_folder": str(self.folder.resolve())}
