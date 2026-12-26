# How Red, Blue and GRC call the shared API (draft)

Base URL on one laptop: `http://127.0.0.1:8000`. Every `/api/v1` call needs the header `X-API-Key`.

| Team | Variable in `.env` | Role |
|---|---|---|
| Red | RED_API_KEY | red_operator |
| Blue | BLUE_API_KEY | soc_analyst |
| GRC | GRC_API_KEY | ciso |
| Admin | ADMIN_API_KEY | admin |

Create your keys with `python scripts/make_env.py`. Never commit `.env`.

- Assets: `GET /api/v1/assets/profile`
- Assets with type, zone, dependencies, RTO, WRT: `GET /api/v1/assets/details`
- Invented users and service accounts: `GET /api/v1/assets/identities`
- Start a run (Red): `POST /api/v1/exercises` with `{"name": "...", "target_asset_ids": ["..."]}`
- Tag traffic (Red): `from shared.tagging import tag_headers`
- Remove tags before ML (Blue): `from shared.tagging import strip_tags`
- Audit log (GRC, admin): `GET /api/v1/admin/audit`

## Added later
- `GET /api/v1/exercises` lists runs, newest first.
- Incident optional fields: see `conventions.md` item 10. Example: `fixtures/incident_patched_sample.json`.
- Over its hourly limit (if `CALL_BUDGET_PER_HOUR` is set) a role gets 429 with code `BUDGET_EXCEEDED`.
- Admin: `GET /api/v1/admin/audit/verify` (ciso, admin) and `GET /api/v1/admin/usage` (admin).
