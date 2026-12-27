"""Small helpers shared by the two Linux parsers."""
from ipaddress import ip_address


def valid_ip(text: str | None) -> str | None:
    """The address if it really is one, else None (logs can say '?' or a host name)."""
    try:
        return str(ip_address(text)) if text else None
    except ValueError:
        return None
