"""What to do, without saying how (SRS M07-01). A target that does not fit the action is refused."""
import re
from dataclasses import dataclass
from enum import Enum
from ipaddress import ip_address


class ActionKind(str, Enum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"


_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")   # no spaces, quotes or signs that a command could read


@dataclass(frozen=True)
class Action:
    kind: ActionKind
    target: str                    # address, host name or account name

    def __post_init__(self):
        text = str(self.target).strip().lower()
        if self.kind is ActionKind.BLOCK_IP:
            address = ip_address(text)     # raises ValueError; networks such as 10.0.0.0/8 are refused
            text = str(getattr(address, "ipv4_mapped", None) or address)
        else:
            if self.kind is ActionKind.DISABLE_USER:
                text = text.rsplit("\\", 1)[-1].split("@", 1)[0]
            else:
                text = _host_name(text)
            if not _NAME.fullmatch(text):
                raise ValueError(f"not a valid {self.kind.value} target")
        object.__setattr__(self, "kind", ActionKind(self.kind))
        object.__setattr__(self, "target", text)


def _host_name(text: str) -> str:
    """dc-01.paylab.test is dc-01. An address stays whole."""
    try:
        return str(ip_address(text))
    except ValueError:
        return text.split(".", 1)[0]
