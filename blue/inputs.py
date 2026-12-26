"""The only Blue module that reads M01's sample files."""
from urllib.parse import urlsplit
from uuid import UUID

from shared.services.asset_registry import load_assets


def asset_id_for(hostname: str | None) -> UUID | None:
    """The registry ID of a host name, or None if the host is not a company asset."""
    if not hostname:
        return None
    wanted = hostname.lower()
    return next((i for i, a in load_assets().items() if a.hostname.lower() == wanted), None)


def asset_id_for_ip(address: str | None) -> UUID | None:
    """The registry ID of an address. ip_or_url is a bare address or a URL such as http://10.10.0.11:3000"""
    if not address:
        return None
    return next((i for i, a in load_assets().items()
                 if address == (urlsplit(a.ip_or_url).hostname or a.ip_or_url)), None)
