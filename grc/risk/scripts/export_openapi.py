"""Write docs/openapi.json, the API description that can be read with the network off."""
import json

from grc.risk.app.config import RISK_ROOT
from grc.risk.app.main import create_app

path = RISK_ROOT / "docs" / "openapi.json"
path.write_text(json.dumps(create_app("sqlite://").openapi(), indent=2) + "\n", encoding="utf-8",
                newline="\n")
print(f"Wrote {path}")
