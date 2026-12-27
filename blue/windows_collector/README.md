# Windows and Active Directory collector (M05-02), Member 3

Reads Windows events and turns them into the common Blue event. Runs alone: no M01 server, no internet,
and no packages except pytest for the tests. Needs Python 3.11 or newer (the project uses 3.14).

## Run (from the repository root)
```
python -m blue.windows_collector                      # the bundled SYNTHETIC sample
python -m blue.windows_collector --file export.xml    # an export: wevtutil qe Security /f:xml, or "Save as XML"
python -m blue.windows_collector --live --max 200     # this Windows computer, as administrator
```
It prints one JSON event per line. Counts and warnings go to stderr.

## Tests
`python -m pytest -q blue/windows_collector/tests`. The GitHub check runs only `tests/`, so run this yourself
before a pull request.

## Use it from the Blue module
```python
from blue.windows_collector import collect_file
from blue.windows_collector.inputs import host_assets

assets = host_assets()
host_ips = {name: item["ip"] for name, item in assets.items()}
host_ids = {name: item["asset_id"] for name, item in assets.items()}
result = collect_file("export.xml", host_ips, host_ids)   # .events, .skipped, .errors, .tags
```

Exercise tags and run IDs are already removed from every event with `blue.sanitize` (DEP-02). They are kept only in
`result.tags`, for scoring. Never give `tags` to a rule or a model.

## Events
| Event | Source | mitre_hint |
|---|---|---|
| 4624 logon | Security | T1021.001 for remote desktop (type 10), otherwise none |
| 4625 failed logon | Security | T1110 |
| 4769 Kerberos service ticket | Security | T1558.003 if granted with RC4 or DES for a non-computer account |
| 4688 process creation | Security | T1547.001 `reg add` on a Run key; T1047 started by WMI, or wmic; T1059.001 PowerShell; T1059.003 cmd |
| 4657 registry value changed | Security | the registry table below |
| 13 registry value set | Sysmon | the registry table below |
| 19, 20, 21 WMI filter, consumer, binding | Sysmon | T1546.003 unless deleted |
| 5861 permanent WMI binding | WMI-Activity | T1546.003 |

Registry: Run and RunOnce keys T1547.001, Winlogon Shell/Userinit T1547.004, Image File Execution Options
Debugger T1546.012, service ImagePath/ServiceDll T1543.003.

**A hint is not an alert.** It names the technique an event is relevant to. M06 decides.

## Fields
| Field | Meaning |
|---|---|
| timestamp_utc | ISO-8601 UTC with `Z` |
| src_ip | the client address, if the event has one |
| dst_ip | the address of the logging host, looked up in `fixtures/assets.json`; only when src_ip is known |
| host_id | asset UUID from `fixtures/assets.json` |
| user | account name without domain |
| process | full path of the program |
| mitre_hint | technique ID or null |
| raw_log | the original event XML; only exercise tags are removed |

Missing values are `null`. Command line, logon type, domain and so on stay in `raw_log`;
`parser.parse_event(raw_log).data` returns them.

## What Windows must be told to log
- 4624, 4625, 4769, 4688: the matching Advanced Audit Policy. 4769 appears only on domain controllers.
- Command lines in 4688: the policy "Include command line in process creation events". Without it `reg add` is missed.
- 4657: "Audit Registry" and an audit rule (SACL) on the keys to watch.
- 13, 19, 20, 21: Sysmon with a configuration that includes them.

## Limits
- A run ID is not found in encodings other than those of `blue.sanitize` and one layer of base64.
- A stage name written to the registry (`setx ATTACK_STAGE recon`) stays in the data field of a Sysmon 13 or 4657 event.
- **The sample is synthetic**, not recorded on a real computer. Every event in it says so, also in `raw_log`.
- **Live mode** was run once on real Windows without administrator rights: the WMI-Activity log was read, Security was refused
  (wevtutil code 5) and Sysmon was not installed (code 15007). Both are reported and the run goes on. The tests use a fake `wevtutil`.
- Live mode reads the newest events once. It does not remember its position, so two runs can return the same event.
- The load on the host is kept low by filtering, a limit and low priority, but it was not measured.
- Kerberoasting with AES tickets gets no hint, and an old service that really uses RC4 does.
- A 5861 event has no usable account name, so its user is null.
- Reads XML only, not binary `.evtx` files.
