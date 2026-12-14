# Roles and permissions (M01-06)

| Endpoint | red_operator | soc_analyst | ciso | admin |
|---|---|---|---|---|
| Read assets, runs, findings, incidents, timeline | yes | yes | yes | yes |
| Create or close an exercise run | yes | no | no | yes |
| Post findings | yes | no | no | yes |
| Post or update incidents | no | yes | no | yes |
| Read the audit log | no | no | yes | yes |

Each role has its own view at `/workspace`. Every create, update and close writes an audit row (who, what, when, request_id). The code never updates or deletes audit rows; the database itself does not enforce this, and the log is not tamper-evident yet (E04).
