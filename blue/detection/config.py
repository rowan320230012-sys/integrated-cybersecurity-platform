"""Rule settings. The defaults fit the small lab company (8 accounts); a larger network needs higher ones."""
import json
from dataclasses import dataclass, fields
from pathlib import Path

LARGEST = 31_536_000   # one year in seconds; larger windows would only overflow the clock


@dataclass(frozen=True)
class Config:
    kerberoast_window_sec: int = 300
    kerberoast_min_services: int = 1         # one weak ticket is already unusual where AES is the default
    kerberoast_ignore_services: tuple[str, ...] = ()   # old services that really need RC4

    spray_window_sec: int = 300
    spray_min_users: int = 3
    spray_ignore_sources: tuple[str, ...] = ()         # for example a shared terminal server

    arp_window_sec: int = 300
    arp_min_changes: int = 2                 # one change can be a replaced network card
    arp_ignore_ips: tuple[str, ...] = ()               # for example a failover (VRRP) address

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if isinstance(item.default, int):
                if type(value) is not int or not 1 <= value <= LARGEST:
                    raise ValueError(f"{item.name} must be a whole number from 1 to {LARGEST}")
            elif not isinstance(value, (list, tuple)) or not all(isinstance(v, str) for v in value):
                raise ValueError(f"{item.name} must be a list of texts")
            else:
                object.__setattr__(self, item.name, tuple(v.lower() for v in value))


def load_config(path: Path) -> Config:
    """A JSON file with only the settings to change, for example {"spray_min_users": 5}."""
    settings = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(settings, dict):
        raise ValueError("the settings file must hold one JSON object")
    if unknown := set(settings) - {item.name for item in fields(Config)}:
        raise ValueError(f"unknown setting: {', '.join(sorted(unknown))}")
    return Config(**settings)
