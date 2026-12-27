# Detection rules (M06-01), Member 3

Correlates normalized events inside a time window and explains every alert. No ML, no response actions.

## Run (from the repository root)
```
python -m blue.windows_collector > windows.jsonl
python -m blue.cli parse blue/samples/auth.log --source auth --provenance synthetic > linux.jsonl
python -m blue.detection windows.jsonl linux.jsonl
python -m blue.detection windows.jsonl linux.jsonl --config settings.json
```
It prints one JSON alert per line. Bad lines, counts and rules without evidence go to stderr.
In code: `detect(events, Config(spray_min_users=5))` returns a `Report` with `alerts`, `checked` and `not_checked`.

Tests: `python -m pytest -q blue/detection`

## Rules
| Rule | Alert when | Settings and defaults |
|---|---|---|
| `kerberoasting` T1558.003 | one account and address gets RC4/DES tickets (4769) for enough different service accounts | `kerberoast_window_sec` 300, `kerberoast_min_services` 1, `kerberoast_ignore_services` |
| `password_spraying` T1110.003 | one address fails to log on as enough different users (4625, auth.log, auditd) | `spray_window_sec` 300, `spray_min_users` 3, `spray_ignore_sources` |
| `arp_spoofing` T1557.002 | one address changes its MAC often enough | `arp_window_sec` 300, `arp_min_changes` 2, `arp_ignore_ips` |

`settings.json` holds only what you change, for example `{"spray_min_users": 5}`. The defaults are a choice for the small
lab company, not measured values.

## An alert
`rule`, `mitre_technique`, `reason` (why it is suspicious), `evidence` (one line per fact), `matched_events` (the complete
events), `first_event_at`, `last_event_at`, `window_sec`, `threshold`, `count`, `host_ids`, `provenance`.
Matches that overlap are one alert. There is no confidence number here; `blue/triage` adds a score and the explanation (M06-03).

## Limitations
- **ARP evidence is missing by default.** Neither Suricata ARP records nor `arpwatch` lines are in our samples, and the
  collectors do not classify them; the rule reads them from `raw_log`. It needs Suricata 8 with ARP logging turned on, or
  `arpwatch` writing to syslog. Without them the rule is reported as `NOT CHECKED`, which does not mean "clean".
- The ARP rule was tested only with synthetic lines written from the documented formats. It misses an attacker who
  never competes with the real owner.
- **Tested only with synthetic events.** Measured on them in [evaluation](../evaluation/RESULTS.md) (M06-05).
- With `kerberoast_min_services` 1, an old service that really uses RC4 gives an alert: add it to the ignore list.
  Kerberoasting with AES tickets is not detected.
- Spraying from many addresses, or slower than the window, is not detected. Neither are failures that only a domain
  controller logs as 4771 or 4776, because those events are not collected.
- Several people behind one shared address (NAT, terminal server) can look like spraying.
- It reads saved events once; it does not run continuously.
