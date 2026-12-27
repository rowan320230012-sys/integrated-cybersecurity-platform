"""pytest bootstrap: make the red/ folder importable so `import redteam` works even
when pytest is launched from elsewhere."""

import sys
from pathlib import Path

RED_ROOT = Path(__file__).resolve().parent.parent
if str(RED_ROOT) not in sys.path:
    sys.path.insert(0, str(RED_ROOT))
