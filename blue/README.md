# Blue Team (CNC 411), Member 3

Log collection and normalization (M05). Runs alone: no M01 server and no internet.
**Detection (M06) and containment (M07) are not implemented yet.**

| Feature | Sources | Code |
|---|---|---|
| M05-01 network | Suricata EVE JSON, UFW/iptables | `collectors/network.py` |
| M05-02 Windows/AD | Security, Sysmon and WMI-Activity events (XML) | `windows_collector/`, see its [README](windows_collector/README.md) |
| M05-03 Linux | auth.log, syslog, auditd | `collectors/syslog.py`, `collectors/auditd.py` |
| M05-04 schema | Linux and network; Windows has the core fields only | `schema.py` |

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
