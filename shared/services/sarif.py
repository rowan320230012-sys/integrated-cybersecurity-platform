"""Validate SARIF 2.1.0 and turn each result into a finding."""
import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft4Validator

from shared.services.errors import ApiError

SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "sarif-2.1.0.json"


@lru_cache(maxsize=1)
def validator() -> Draft4Validator:
    return Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))


def findings_from_sarif(document: dict) -> list[dict]:
    """Each result carries the finding fields in its `properties` object."""
    problems = [{"field": ".".join(str(p) for p in e.absolute_path), "problem": e.message[:200]}
                for e in validator().iter_errors(document)]
    if problems:
        raise ApiError(422, "INVALID_SARIF", "Not a valid SARIF 2.1.0 document", problems[:20])
    findings = []
    for run in document["runs"]:
        for result in run.get("results", []):
            item = dict(result.get("properties", {}))
            item.pop("tags", None)
            item.setdefault("description", result["message"].get("text", ""))
            item.setdefault("title", result.get("ruleId", ""))
            findings.append(item)
    if not findings:
        raise ApiError(422, "INVALID_SARIF", "The SARIF document has no results")
    return findings
