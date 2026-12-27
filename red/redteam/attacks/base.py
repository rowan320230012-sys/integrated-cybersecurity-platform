"""Shared plumbing for attack modules."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from ..agent.session import SessionMemory
from ..inputs.asset_loader import Asset
from ..transport.http_client import Transport
from ..verify.oob_listener import OOBListener


@dataclass
class AttackContext:
    transport: Transport
    asset: Asset
    base_url: str
    memory: SessionMemory
    oob: OOBListener | None = None


def token(prefix: str = "r") -> str:
    """A unique, harmless marker/beacon token (used to find reflections / OOB hits)."""
    return prefix + secrets.token_hex(4)


class AttackModule:
    name = "attack"
    vectors: tuple[str, ...] = ()

    def run(self, ctx: AttackContext) -> list:
        raise NotImplementedError
