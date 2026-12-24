"""M08-04: inventory of AI models with ISO 42001 / PDPL / GDPR checks."""
import json

from grc.compliance import store

REQUIRED = {
    "data_minimisation": "data minimisation is not described",
    "autonomy_limit": "no limit on autonomous actions",
    "injection_control": "no prompt injection control",
    "privacy_basis": "no PDPL/GDPR basis or statement",
    "owner": "no accountable owner",
}
FIELDS = ["model_id", "name", "team", "purpose", "status", *REQUIRED]


def check(model: dict) -> list[str]:
    return [problem for field, problem in REQUIRED.items() if not str(model.get(field, "")).strip()]


def models() -> list[dict]:
    with store.connect() as con:
        rows = [json.loads(r[0]) for r in con.execute("SELECT data FROM ai_models ORDER BY model_id")]
    return [{**m, "problems": check(m)} for m in rows]


def save(model: dict) -> None:
    model = {f: str(model.get(f, "")).strip()[:300] for f in FIELDS}
    if not model["model_id"] or not model["name"]:
        raise ValueError("model id and name are required")
    with store.connect() as con:
        con.execute("INSERT OR REPLACE INTO ai_models VALUES(?,?)", (model["model_id"], json.dumps(model)))
