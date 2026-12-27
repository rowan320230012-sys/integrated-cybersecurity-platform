"""Targets that no action may ever touch (SRS M07-03). Approval does not change that."""
import os
from ipaddress import ip_address
from urllib.parse import urlsplit

from blue.response.actions import Action, ActionKind
from shared.services.asset_registry import load_assets

# The GRC servers are not in the registry. Name their addresses in BLUE_PROTECTED_IPS, separated by commas.
PROTECTED_HOSTS = {"dc-01", "fw-edge-01", "siem-01"}                       # domain controller, gateway, log server
PROTECTED_IPS = {"10.10.0.1", "10.10.1.1", "10.10.2.1", "10.10.3.1"}      # gateway of every network zone
PROTECTED_USERS = {"administrator", "krbtgt", "root"}                     # needed for recovery


def _addresses() -> dict[str, str]:
    """address -> host name, from the asset registry."""
    return {urlsplit(a.ip_or_url).hostname or a.ip_or_url: a.hostname.lower() for a in load_assets().values()}


def _protected_ips() -> set[str]:
    """A wrong address in the setting stops everything instead of leaving a server unprotected."""
    extra = {str(ip_address(part.strip())) for part in os.getenv("BLUE_PROTECTED_IPS", "").split(",") if part.strip()}
    return PROTECTED_IPS | extra


def refusal(action: Action) -> str | None:
    """Why this action is forbidden, or None."""
    if action.kind is ActionKind.DISABLE_USER:
        return f"{action.target} is a protected account" if action.target in PROTECTED_USERS else None
    try:
        address = ip_address(action.target)
    except ValueError:
        address = None
    host = _addresses().get(action.target, action.target)
    if host in PROTECTED_HOSTS or action.target in _protected_ips():
        return f"{action.target} is protected infrastructure"
    if address and (address.is_loopback or address.is_unspecified or address.is_multicast
                    or address.is_link_local or str(address).endswith(".255")):
        return f"{action.target} is not the address of one computer"
    if action.kind is ActionKind.ISOLATE_HOST and host not in _addresses().values():
        return f"{action.target} is not in the asset registry"
    return None
