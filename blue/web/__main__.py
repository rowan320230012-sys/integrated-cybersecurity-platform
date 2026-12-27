"""Start the Blue Team application: python -m blue.web, then open http://127.0.0.1:8006"""
import argparse
import os
import sys
from pathlib import Path

import uvicorn
from dotenv import load_dotenv

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python -m blue.web", description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="0.0.0.0 only inside a container")
    parser.add_argument("--port", type=int, default=8006)
    parser.add_argument("--data", type=Path, help="folder of the database (default blue_output/web)")
    args = parser.parse_args()
    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    if not (os.getenv("BLUE_API_KEY") or os.getenv("ADMIN_API_KEY")):
        sys.exit("No access key. Run this once: python scripts/make_env.py")
    from blue.web.app import create_app
    uvicorn.run(create_app(args.data), host=args.host, port=args.port)
