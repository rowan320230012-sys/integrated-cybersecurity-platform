#!/usr/bin/env python
"""
One-command standalone demo. Starts the bundled lab, runs a full exercise, prints the
verified findings + chain, and exports JSON/SARIF to red/out/.

    python run_demo.py            # normal lab
    python run_demo.py --waf      # WAF-protected lab
    python run_demo.py --evasion  # E01-01 adaptation demo

Everything stays inside the hard-coded allowlist (loopback / lab subnet).
"""

import sys
from pathlib import Path

# make `redteam` and `lab` importable when run from the red/ folder
sys.path.insert(0, str(Path(__file__).resolve().parent))

from redteam.console.cli import main

if __name__ == "__main__":
    if "--evasion" in sys.argv:
        raise SystemExit(main(["evasion"]))
    args = ["run"]
    if "--waf" in sys.argv:
        args.append("--waf")
    raise SystemExit(main(args))
