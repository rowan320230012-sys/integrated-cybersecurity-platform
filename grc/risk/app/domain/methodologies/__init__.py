"""The selectable methods. Each module has a CONFIG and an assess() function."""
from grc.risk.app.domain.methodologies import nist

METHODS = {nist.CONFIG["id"]: nist}
