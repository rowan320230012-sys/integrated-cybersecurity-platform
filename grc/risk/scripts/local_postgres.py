"""Run a local PostgreSQL for development. Leave the terminal open; Ctrl+C stops it.

Data stays in grc/risk/.pgdata. Local use only: it accepts connections without a password.
"""
import time
from pathlib import Path

import pixeltable_pgserver as pgserver

data = Path(__file__).resolve().parents[1] / ".pgdata"
data.mkdir(exist_ok=True)
server = pgserver.get_server(data, cleanup_mode="stop")
url = server.get_uri().replace("postgresql://", "postgresql+psycopg://", 1)
print("PostgreSQL is running. In the other terminal, first run:", flush=True)
print(f"$env:GRC_DATABASE_URL = '{url}'", flush=True)
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("Stopping PostgreSQL")
