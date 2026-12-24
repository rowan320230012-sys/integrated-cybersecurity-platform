"""The selectable methods. Each module has CONFIG, RULES, Inputs and assess()."""
from grc.risk.app.domain.methodologies import nist

METHODS = {nist.CONFIG["id"]: nist}
