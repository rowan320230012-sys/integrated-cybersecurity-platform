# Blue Team (CNC 411), Member 3

Log collection and normalization (M05). Runs alone: no M01 server and no internet.
Detection has rules (M06-01, [detection](detection/README.md)) and a behavioural model (M06-02,
[anomaly](anomaly/README.md)). `python -m blue.soc` runs everything together: see "From logs to a safe action".

| Feature | Sources | Code |
|---|---|---|
| M05-01 network | Suricata EVE JSON, UFW/iptables | `collectors/network.py` |
| M05-02 Windows/AD | Security, Sysmon and WMI-Activity events (XML) | `windows_collector/`, see its [README](windows_collector/README.md) |
| M05-03 Linux | auth.log, syslog, auditd | `collectors/syslog.py`, `collectors/auditd.py` |
| M05-04 schema | Linux and network; Windows has the core fields only | `schema.py` |
| M06-03 explanation | every detection and every action request | `triage/analyze.py`, `anomaly/explain.py` |
| M06-04 brief | ATT&CK notes and the asset list, optional local model | `triage/brief.py`, `triage/attack_notes.json` |
| M06-05 evaluation | labelled Linux and Windows test set | `evaluation/`, [results](evaluation/RESULTS.md) |
| M07-01 drivers | iptables, Windows Firewall, AD, FortiGate, Cisco | `response/drivers.py` |
| M07-02 approval | who may decide, and the action log | `response/gate.py` |
| M07-03 protected assets | never touched, also not after approval | `response/guard.py` |
| M07-04 patch retest, times | lab shop, web filter, incidents for API-04 | `response/virtual_patch.py`, `response/incidents.py` |

`sanitize.py` removes exercise tags. `inputs.py` looks up assets in `fixtures/assets.json`.

## Run (from the repository root)
Install the packages first: `python -m pip install -r blue/requirements-dev.txt`
```
python -m blue.cli parse blue/samples/auth.log     --source auth     --provenance synthetic
python -m blue.cli parse blue/samples/syslog.log   --source syslog   --provenance synthetic
python -m blue.cli parse blue/samples/audit.log    --source auditd   --provenance synthetic
python -m blue.cli parse blue/samples/eve.json     --source suricata --provenance synthetic
python -m blue.cli parse blue/samples/firewall.log --source firewall --provenance synthetic
python -m blue.windows_collector                       # bundled synthetic sample
python -m blue.windows_collector --file export.xml
python -m blue.windows_collector --live --max 200      # on Windows, as administrator
```
Each prints one JSON event per line; bad lines and counts go to stderr. Options of `blue.cli parse`:

| Option | Use |
|---|---|
| `--year 2026` | syslog times without a year (`Dec 25 10:00:00`) |
| `--utc-offset +02:00` | syslog times without a time zone |
| `--asset HOSTNAME` | the company asset the logs belong to |
| `--show-tags` | also print the exercise tags, for scoring only |
| `--pretty` | indented JSON |

## From logs to a safe action
```
python -m blue.soc run --auth blue/samples/spray_burst.log --windows blue/windows_collector/samples/synthetic_events.xml --provenance synthetic
python -m blue.soc list                                              # what waits, and why
python -m blue.soc approve REQUEST_ID --by "Your name"
python -m blue.soc reject REQUEST_ID --by "Your name" --reason "known scanner"
python -m blue.soc patch --finding fixtures/finding_sample.json --by "Your name"
python -m blue.evaluation                                            # confusion matrix and trade-offs
```
`run` reads any of `--auth --syslog --auditd --suricata --firewall --windows`. It writes `blue_output/`: one JSON per
incident, one brief per incident, and `actions.jsonl`, where lines are only added. The folder holds log lines, so Git
ignores it. `--post http://127.0.0.1:8000` also sends the incidents to the shared API, with `BLUE_API_KEY` from the
environment. If the API is down, the files stay; run the same command again later. Nothing is sent or done twice.

**Score.** A rule alone or the model alone gives at most 0.89. Both together give 0.95. These numbers are our choice and
not a probability. The explanation lists the features, the log lines and the reasoning. For the model, the features are
its exact path contributions (base + contributions = score), a simpler relative of SHAP.

**Who decides**

| Case | Result |
|---|---|
| Domain controller, firewall, log server, zone gateways, `BLUE_PROTECTED_IPS`, recovery accounts | refused, also after approval |
| Asset or target of tier 1 or 2 | a person must approve |
| Tier 3 or 4: isolate a host, disable a user | a person must approve |
| Tier 3 or 4: block an address, score below 0.90 | a person must approve |
| Tier 3 or 4: block an address, score 0.90 or more | automatic |

A language model only rewords the summary of a brief. It cannot create, approve or run an action.

**Dry run.** Nothing is changed unless `--live` is given, and `--live` works only in the lab container, only with
iptables. The other drivers only show their commands. A dry run is reported to GRC as `pending_approval`, never as
`executed`, because GRC lowers the residual risk for `executed`. To see a real block that changes only the container:
```
docker compose build blue
docker compose run --rm --entrypoint sh blue -c "python -m blue.soc run --auth blue/samples/spray_burst.log --provenance synthetic --out /tmp/o --live; iptables -S"
```
**Local model (optional).** Set `OLLAMA_MODEL`. Only an address on this computer is accepted. Text with a number, address
or technique that is not in the alert is dropped and the template is used.

## Tests
`python -m pytest -q blue`. The GitHub check runs only `tests/`, so run this yourself before a pull request.

## What is recognised
| Source | Events |
|---|---|
| auth, syslog | SSH logins, sudo (run, failed, denied), cron runs and changes, service starts, outbound firewall lines |
| auditd | logins, sudo, cron and systemd file changes, outbound connections, program starts |
| suricata | alerts; dns, flow, http, ssh and tls traffic |
| firewall | blocked, allowed or logged packets: inbound, outbound, forwarded |
| Windows | 4624, 4625, 4657, 4688, 4769; Sysmon 13, 19, 20, 21; WMI 5861 |

Other valid lines become `other` events. The Windows collector counts them as skipped instead.

## Event schema
| Field | ECS name | Meaning |
|---|---|---|
| `timestamp_utc` | `@timestamp` | UTC time |
| `src_ip`, `dst_ip` | `source.ip`, `destination.ip` | addresses, if the log has them |
| `host_id` | `host.id` | asset UUID, or null for an unknown host |
| `user` | `user.name` | account |
| `process` | `process.name` or `process.executable` | program name or path |
| `mitre_hint` | `threat.technique.id` | a technique the event is relevant to; **not an alert** |
| `raw_log` | `event.original` | the evidence, without exercise tags |
| `source` | `event.dataset` | auth, syslog, auditd, suricata, firewall |
| `provenance` | none | `lab` or `synthetic` |
| `event_type` | `event.action` | for example `auth_failure`, `network_alert` |
| `hostname` | `host.name` | as written in the log |
| `attributes` | none | other details, such as port, command or signature |

- `host_id` is always looked up in `fixtures/assets.json`, and is null if nothing matches:
  - Suricata: the asset with the destination address, else the source address, else `--asset`, else the sensor name
    (the record's `host` field). It is therefore usually not the sensor.
  - Windows: the computer that logged the event, by its name without the domain (`DC-01.paylab.test` is `dc-01`).
- The Windows collector returns only the eight SRS fields (`timestamp_utc` to `raw_log`), as plain dictionaries.
- For Windows, `dst_ip` is the logging host's address from the asset list, because Windows does not log it.

## Exercise tags (DEP-02)
Run IDs and attack stages are removed from every event before it is returned. They are kept apart in `Result.tags`,
for scoring only. Never give them to a rule or a model.

- Handled: headers, JSON, name/value pairs, URL-encoded and escaped text, auditd hex, braces and command-line forms.
  Windows also: one layer of base64, including PowerShell `-EncodedCommand`.
- Suricata traffic copies (`payload`, `packet`, HTTP bodies) are read for tags and then always removed.
- Only a real UUID or a known stage is removed, so a fake tag cannot delete evidence.

## Provenance
Everything in `samples/` and `windows_collector/samples/` is **synthetic**: made up, not recorded.
`--provenance` is required, and a file with a `# SYNTHETIC` line cannot be labelled `lab`. That check depends on the
line being there; for other files the label is what the user says. Windows events have no provenance field, but every
sample event carries a SYNTHETIC comment in `raw_log`.

## Limitations
- FortiGate, Cisco, Active Directory and Windows Firewall commands were never sent to a real device.
- The brief was not tested with a real Ollama model, only with a replacement in the tests.
- The ATT&CK notes cover the seven techniques we use, not the whole of ATT&CK.
- The patch retest works for SQL injection findings with a `GET /path?q=...` proof, against our own small lab shop. The
  filter has one rule and can be bypassed. Only the sample finding was used, because there are no Red findings yet.
- GRC has no address in the asset list: put its servers in `BLUE_PROTECTED_IPS`.
- For saved logs, "detected" is the time of the event that completed the evidence, not the time you ran the command.
- **Tested only with synthetic data**, not with logs from real lab machines. Windows `--live` has not been run on real
  Windows.
- The Windows collector has its own command and result format; it is not part of `blue.cli`.
- `blue.cli` reads a file once. It does not follow a growing log.
- Tags in base64 are not found in Linux and firewall logs or in URLs, and base64 inside base64 is never opened. A stage
  name written to the Windows registry (`setx ATTACK_STAGE recon`) can stay. A model must therefore use a fixed list of
  features and never `raw_log`.
- A 32-character hash under a run-ID name looks like a UUID and is removed. A cut-off run ID is kept.
- iptables lines count as blocked only if the log prefix contains BLOCK, DROP, REJECT or DENY.
- Kerberoasting is hinted only for RC4 or DES tickets, not AES.
