"""Send fixtures/finding_sample.json to our own running service (standalone demo)."""
import json
import os

import httpx

from grc.risk.app.ingestion.fixtures import load_finding
import grc.risk.app.config  # noqa: F401  (reads .env)

reply = httpx.post("http://127.0.0.1:8005/webhooks/finding",
                   json=load_finding().model_dump(mode="json"),
                   headers={"X-API-Key": os.environ["ADMIN_API_KEY"]})
print(reply.status_code, json.dumps(reply.json(), indent=2))
