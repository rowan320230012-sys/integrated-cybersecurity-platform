"""Read host identity and address from the shared asset registry."""
import json
from pathlib import Path
from urllib.parse import urlsplit

ASSETS = Path(__file__).resolve().parents[2] / "fixtures" / "assets.json"


def host_assets(path: Path = ASSETS) -> dict[str, dict[str, str]]:
    """Map normalized hostnames to their asset UUID and IP address."""
    assets = json.loads(path.read_text(encoding="utf-8"))
    result = {}

    for asset in assets:
        hostname = asset["hostname"].lower()
        address = urlsplit(asset["ip_or_url"]).hostname or asset["ip_or_url"]

        result[hostname] = {
            "asset_id": asset["asset_id"],
            "ip": address,
        }

    return result


def host_ips(path: Path = ASSETS) -> dict[str, str]:
    """Keep the existing hostname-to-IP interface."""
    return {
        hostname: details["ip"]
        for hostname, details in host_assets(path).items()
    }