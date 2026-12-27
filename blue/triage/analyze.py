"""Rules and model together, each result with its features, log evidence and reasoning (SRS M06-03).

The reasoning is built from the events and the settings by fixed code. No language model is involved.
"""
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from uuid import UUID

from sklearn.ensemble import RandomForestClassifier

from blue.anomaly.dataset import MALICIOUS, WINDOW
from blue.anomaly.explain import contributions
from blue.anomaly.features import FeatureRow, extract_features
from blue.anomaly.model import predict
from blue.detection import Alert, Config, detect
from blue.detection.rules import arp_claims
from blue.inputs import asset_id_for_ip
from blue.schema import Event, EventType
from blue.triage.detection import Detection
from blue.triage.knowledge import technique
from shared.models.incident import Explanation, Feature
from shared.services.asset_registry import load_assets

MAX_EVIDENCE = 10
ML_THRESHOLD = 0.5
# Automatic blocking needs 0.90 (blue/response). One detector alone never reaches it, because a busy shared
# gateway can look like spraying to the rule. Only a rule and the model together can.
ONE_DETECTOR, BOTH_AGREE = 0.89, 0.95
_MEASURE = {"kerberoasting": "weakly_encrypted_service_tickets", "password_spraying": "different_users_failed",
            "arp_spoofing": "mac_address_changes"}
_LOGINS = {EventType.AUTH_SUCCESS, EventType.AUTH_FAILURE}
_CONNECTIONS = {EventType.NETWORK_TRAFFIC, EventType.NETWORK_ALERT, EventType.OUTBOUND_CONNECTION}


def rule_confidence(count: int, threshold: int) -> float:
    """0.80 when the threshold is just reached, 0.03 more for each step above it, at most ONE_DETECTOR.
    A team assumption that orders alerts by evidence. It is not a measured probability."""
    return min(ONE_DETECTOR, round(0.80 + 0.03 * (count - threshold), 2))


def _asset(host_ids: Iterable[UUID | str | None], src_ip: str | None) -> UUID | None:
    """The most critical registered asset involved, so that the approval rules are never too weak."""
    known = {UUID(str(i)) for i in host_ids if i}
    if src_ip and (own := asset_id_for_ip(src_ip)):
        known.add(own)
    assets = load_assets()
    found = [assets[i] for i in known if i in assets]
    return min(found, key=lambda a: (a.criticality_tier, a.hostname)).asset_id if found else None


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _from_alert(alert: Alert) -> Detection | None:
    ips = {str(e["src_ip"]) for e in alert.matched_events if e["src_ip"]}
    src_ip = ips.pop() if len(ips) == 1 else None
    address = src_ip
    if alert.rule == "arp_spoofing":     # the address belongs to the victim, so there is no source to block
        src_ip, address = None, arp_claims(alert.matched_events[-1])[-1][0]
    asset_id = _asset(alert.host_ids + [e.get("host_id") for e in alert.matched_events], address)
    if asset_id is None:
        return None
    return Detection(
        alert_type=alert.rule, detector="rule", mitre_technique=alert.mitre_technique,
        confidence=rule_confidence(alert.count, alert.threshold),
        explanation=Explanation(
            top_features=[Feature(name=f"{_MEASURE[alert.rule]}={alert.count} (threshold {alert.threshold})",
                                  contribution=1.0)],
            evidence=alert.evidence,
            rationale=f"{alert.reason} Observed {alert.count} within {alert.window_sec} seconds; "
                      f"the rule needs {alert.threshold}."),
        asset_id=asset_id, first_event_at=_time(alert.first_event_at), detected_at=_time(alert.last_event_at),
        src_ip=src_ip, users=tuple(sorted({e["user"] for e in alert.matched_events if e["user"]})),
        provenance=tuple(alert.provenance), next_steps=technique(alert.mitre_technique)["investigate"],
        matched=tuple(alert.matched_events))


# --- model ---

def _story(names: list[str], values: dict[str, float]) -> str:
    """The technique suggested by the features that pushed the score up most."""
    first = names[0]
    if first.startswith("dns_"):
        return "T1071.004"
    if first in ("lat_auth_failures", "auth_failure_burst", "lat_users") and values["lat_auth_failures"]:
        return "T1110.003" if values["lat_users"] > 2 else "T1110.001"
    return "T1021"


def _evidence(events: list[Event], technique_id: str) -> list[Event]:
    if technique_id == "T1071.004":
        return [e for e in events if e.attributes.get("dns_query")]
    if technique_id.startswith("T1110"):
        return [e for e in events if e.event_type is EventType.AUTH_FAILURE]
    return [e for e in events if e.event_type in _LOGINS or e.event_type in _CONNECTIONS]


def _line(event: Event) -> str:
    return f"{event.timestamp_utc:%Y-%m-%dT%H:%M:%SZ} [{event.source.value}] {event.raw_log[:300]}"


def _by_window(events: list[Event]) -> dict[tuple, list[Event]]:
    """The events of every feature row, found once instead of once for each row."""
    groups = defaultdict(list)
    for event in events:
        if event.src_ip:
            start = int(event.timestamp_utc.timestamp()) // WINDOW * WINDOW
            groups[event.provenance, str(event.src_ip), start].append(event)
    return groups


def _from_row(model: RandomForestClassifier, row: FeatureRow, events: list[Event], score: float,
              threshold: float) -> Detection | None:
    """`events` are those of this row."""
    mine = sorted(events, key=lambda e: e.timestamp_utc)
    base, moves = contributions(model, row)
    raised = sorted((n for n in moves if moves[n] > 0), key=lambda n: -moves[n])
    technique_id = _story(raised, row.values)
    chosen = _evidence(mine, technique_id) or mine
    asset_id = _asset([e.host_id for e in mine], row.src_ip)
    if asset_id is None or not chosen:
        return None
    top = raised[:5]
    lines = [_line(e) for e in chosen[:MAX_EVIDENCE]]
    if len(chosen) > MAX_EVIDENCE:
        lines.append(f"... and {len(chosen) - MAX_EVIDENCE} more matching events")
    return Detection(
        alert_type="behavioural_anomaly", detector="ml", mitre_technique=technique_id,
        confidence=min(ONE_DETECTOR, round(score, 3)),
        explanation=Explanation(
            top_features=[Feature(name=f"{n}={row.values[n]:g}", contribution=round(moves[n], 4)) for n in top],
            evidence=lines,
            rationale=f"In five minutes {row.src_ip} behaved more like the synthetic attacks than the normal activity "
                      f"in the training data: score {score:.2f}, average {base:.2f}, limit {threshold:g}. "
                      "Raised most by "
                      + ", ".join(f"{n} = {row.values[n]:g} (+{moves[n]:.2f})" for n in top[:3])
                      + f". {technique_id} is suggested by those features; the model itself names no technique."),
        asset_id=asset_id, first_event_at=chosen[0].timestamp_utc, detected_at=chosen[-1].timestamp_utc,
        src_ip=row.src_ip, users=tuple(sorted({e.user for e in chosen if e.user})),
        provenance=(row.provenance.value,), next_steps=technique(technique_id)["investigate"],
        matched=tuple(e.model_dump(mode="json") for e in chosen))


def _merge(rules: list[Detection], anomalies: list[Detection]) -> list[Detection]:
    """If a rule and the model describe the same source and technique family at the same time, keep one."""
    result, used = [], set()
    for rule in rules:
        same = [(n, a) for n, a in enumerate(anomalies)
                if n not in used and a.src_ip and a.src_ip == rule.src_ip
                and a.mitre_technique.split(".")[0] == rule.mitre_technique.split(".")[0]
                and a.first_event_at <= rule.detected_at and rule.first_event_at <= a.detected_at]
        if not same:
            result.append(rule)
            continue
        used |= {n for n, _ in same}
        best = max((a for _, a in same), key=lambda a: a.confidence)
        result.append(Detection(**{
            **rule.__dict__, "detector": "rule+ml", "confidence": BOTH_AGREE,
            "matched": rule.matched + tuple(e for e in best.matched if e["raw_log"] not in
                                            {old["raw_log"] for old in rule.matched}),
            "explanation": Explanation(
                top_features=rule.explanation.top_features + best.explanation.top_features,
                evidence=rule.explanation.evidence,
                rationale=f"{rule.explanation.rationale} The model agrees. {best.explanation.rationale}")}))
    return result + [a for n, a in enumerate(anomalies) if n not in used]


def analyze(events: Iterable[Event], model: RandomForestClassifier | None = None,
            config: Config = Config(), ml_threshold: float = ML_THRESHOLD) -> tuple[list[Detection], list[str]]:
    """(detections in time order, notes about what could not be checked). Works without a model."""
    events = list(events)
    report = detect([_for_rules(e) for e in events], config)
    notes = [f"{rule}: not checked, {why}" for rule, why in report.not_checked.items()]
    found, anomalies = [], []
    for alert in report.alerts:
        detection = _from_alert(alert)
        if detection:
            found.append(detection)
        else:
            notes.append(f"{alert.rule}: alert without a registered asset, not exported: {alert.reason}")
    if model is not None:
        rows, groups = extract_features(events, WINDOW), _by_window(events)
        for row, guess in zip(rows, predict(model, rows)):
            score = guess.confidence if guess.label == MALICIOUS else 1 - guess.confidence
            if score >= ml_threshold and score > 0 and any(m > 0 for m in contributions(model, row)[1].values()):
                if detection := _from_row(
                        model, row, groups[row.provenance, row.src_ip, int(row.window_start.timestamp())], score, ml_threshold):
                    anomalies.append(detection)
                else:
                    notes.append(f"model: {row.src_ip} is suspicious but touches no registered asset")
    return sorted(_merge(found, anomalies), key=lambda d: (d.detected_at, d.alert_type)), notes


def _for_rules(event: Event) -> Event | dict:
    """The rules read Windows details from the raw XML, so Windows events go back to the collector's format."""
    if event.source.value != "windows":
        return event
    row = event.model_dump(mode="json")
    return {name: row[name] for name in ("timestamp_utc", "src_ip", "dst_ip", "host_id", "user", "process",
                                         "mitre_hint", "raw_log")}
