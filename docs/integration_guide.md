# How Red, Blue and GRC call the shared API (draft)

Base URL on one laptop: `http://127.0.0.1:8000`. Every `/api/v1` call needs the header `X-API-Key`.

| Team | Variable in `.env` | Role |
|---|---|---|
| Red | RED_API_KEY | red_operator |
| Blue | BLUE_API_KEY | soc_analyst |
| GRC | GRC_API_KEY | ciso |
| Admin | ADMIN_API_KEY | admin |

## Integrated mode
```
python scripts/make_env.py
python -m grc.risk.scripts.make_signing_key
docker compose -f docker-compose.yml -f docker-compose.integrated.yml up -d --build --wait
python scripts/e2e_platform.py
```
The second file connects the shared API with the GRC risk part. Without it every part runs alone. The script sends the
sample finding, lets Blue detect an attack in synthetic logs, retests the finding after a virtual patch, and checks that
GRC raises the inherent risk and then lowers the residual risk. It prints PASS or FAIL for 11 steps and adds synthetic rows, so use a test database.

## Calls
Create your keys with `python scripts/make_env.py`. Never commit `.env`.

- Assets: `GET /api/v1/assets/profile`
- Assets with type, zone, dependencies, RTO, WRT: `GET /api/v1/assets/details`
- Invented users and service accounts: `GET /api/v1/assets/identities`
- Start a run (Red): `POST /api/v1/exercises` with `{"name": "...", "target_asset_ids": ["..."]}`
- Tag traffic (Red): `from shared.tagging import tag_headers`
- Remove tags before ML (Blue): `from shared.tagging import strip_tags`
- Audit log (GRC, admin): `GET /api/v1/admin/audit`
