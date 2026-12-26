# Roles and permissions (M01-06)

| Endpoint | red_operator | soc_analyst | ciso | admin |
|---|---|---|---|---|
| Read assets, runs, findings, incidents, timeline | yes | yes | yes | yes |
| Create or close an exercise run | yes | no | no | yes |
| Post findings | yes | no | no | yes |
| Post or update incidents | no | yes | no | yes |
| Read the audit log and check it (`/admin/audit`, `/admin/audit/verify`) | no | no | yes | yes |
| Read usage and cost numbers (`/admin/usage`) | no | no | no | yes |

Each role has its own view at `/workspace`. Every create, update and close writes an audit row (who, what, when, request_id). The code never updates or deletes audit rows; the database itself does not enforce this. Instead the log is tamper-evident: each row carries a seal (SHA-256, or HMAC-SHA256 when `AUDIT_HMAC_KEY` is set) over its own content and the previous row's seal, so a changed or removed row is found by `GET /api/v1/admin/audit/verify`. Rows deleted from the end are not found unless the latest `head_seal` was written down elsewhere. An optional `CALL_BUDGET_PER_HOUR` limits calls per role (HTTP 429, admin exempt).
