"""How each product does it (SRS M07-01, OQ-03). Every driver shows its commands; only iptables can run them.

Commands are lists of words and never go through a shell. The cloud and Windows drivers have no code that connects to
anything: they are dry-run by design, because the lab has no such devices.
"""
import os
import subprocess
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from blue.response.actions import Action, ActionKind
from shared.services.asset_registry import load_assets


class Driver(Protocol):
    name: str
    kinds: frozenset[ActionKind]

    def plan(self, action: Action) -> list[list[str]]: ...
    def run(self, action: Action) -> str: ...


def _address(action: Action) -> str:
    """The address of a host in the registry; an address stays as it is."""
    for asset in load_assets().values():
        if asset.hostname.lower() == action.target:
            return urlsplit(asset.ip_or_url).hostname or asset.ip_or_url
    return action.target


class DryRunOnly:
    def run(self, action: Action) -> str:
        raise RuntimeError(f"the {self.name} driver is dry-run only")


class Iptables:
    """Real execution only inside our own lab container, which sets BLUE_LAB_CONTAINER=1."""
    name = "iptables"
    kinds = frozenset({ActionKind.BLOCK_IP, ActionKind.ISOLATE_HOST})

    def plan(self, action):
        address = _address(action)
        tool = "ip6tables" if ":" in address else "iptables"
        rule = [["-s", address]] if action.kind is ActionKind.BLOCK_IP else [["-s", address], ["-d", address]]
        return [[tool, "-I", chain, *match, "-j", "DROP"] for match in rule for chain in ("INPUT", "FORWARD")]

    def run(self, action):
        if os.getenv("BLUE_LAB_CONTAINER") != "1" or not Path("/.dockerenv").exists():
            raise RuntimeError("real execution is allowed only inside the lab container")
        for command in self.plan(action):
            exists = [command[0], "-C", command[2], *command[3:]]
            if subprocess.run(exists, capture_output=True, timeout=10).returncode:   # not there yet
                subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
        return "rules active"


class WindowsFirewall(DryRunOnly):
    name = "windows_firewall"
    kinds = frozenset({ActionKind.BLOCK_IP, ActionKind.ISOLATE_HOST})

    def plan(self, action):
        address = _address(action)
        return [["New-NetFirewallRule", "-DisplayName", f"SOAR block {address}", "-Direction", direction,
                 "-RemoteAddress", address, "-Action", "Block"] for direction in ("Inbound", "Outbound")]


class ActiveDirectory(DryRunOnly):
    name = "active_directory"
    kinds = frozenset({ActionKind.DISABLE_USER})

    def plan(self, action):
        return [["Disable-ADAccount", "-Identity", action.target]]


class FortiGate(DryRunOnly):
    name = "fortigate"
    kinds = frozenset({ActionKind.BLOCK_IP, ActionKind.ISOLATE_HOST})

    def plan(self, action):
        address = _address(action)
        name = f"soar-{address}"
        return [["POST", "/api/v2/cmdb/firewall/address", f'{{"name": "{name}", "subnet": "{address}/32"}}'],
                ["POST", "/api/v2/cmdb/firewall/addrgrp/soar-blocked/member", f'{{"name": "{name}"}}']]


class Cisco(DryRunOnly):
    name = "cisco"
    kinds = frozenset({ActionKind.BLOCK_IP, ActionKind.ISOLATE_HOST})

    def plan(self, action):
        address = _address(action)
        lines = [f"deny ip host {address} any"]
        if action.kind is ActionKind.ISOLATE_HOST:
            lines.append(f"deny ip any host {address}")
        return [["configure terminal"], ["ip access-list extended SOAR-BLOCK"], *([line] for line in lines), ["end"]]


DRIVERS: dict[str, Driver] = {
    d.name: d for d in (Iptables(), WindowsFirewall(), ActiveDirectory(), FortiGate(), Cisco())}
DEFAULT = {ActionKind.BLOCK_IP: "iptables", ActionKind.ISOLATE_HOST: "iptables",
           ActionKind.DISABLE_USER: "active_directory"}
