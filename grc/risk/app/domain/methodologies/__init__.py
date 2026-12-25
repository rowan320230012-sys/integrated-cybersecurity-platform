"""The selectable methods. Each module has CONFIG, RULES, Inputs, assess(),
residual_inputs() and residual_level()."""
from grc.risk.app.domain.methodologies import (cramm, ebios_rm, iso_27005, mehari, nist,
                                               octave_allegro)

METHODS = {module.CONFIG["id"]: module
           for module in (nist, iso_27005, octave_allegro, cramm, mehari, ebios_rm)}


def level_order(method_id: str) -> list[str]:
    """The risk levels of one method, lowest first. They mean nothing in another method."""
    config = METHODS[method_id].CONFIG
    return config.get("risk_levels") or config["levels"]
