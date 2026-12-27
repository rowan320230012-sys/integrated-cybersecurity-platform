"""Tests for M02-01 — GRC-driven target prioritization."""

from redteam.inputs.asset_loader import load_assets
from redteam.recon.prioritize import prioritize


def test_assets_load():
    assets = load_assets()
    assert len(assets) == 12
    ids = {a.hostname for a in assets}
    assert "payments-api-01" in ids and "support-bot-01" in ids


def test_payments_api_is_top_reachable_target():
    ranked = prioritize(load_assets(), reachable_only=True)
    # payments-api-01: tier 1 + PCI/GDPR/PDPL/ISO27001 + reachable -> should top the list
    assert ranked[0].asset.hostname == "payments-api-01"
    # every reachable target is an HTTP surface Red can reach
    assert all(r.reachable for r in ranked)
    # rationale is human-readable (defensible in oral exam)
    assert "tier 1" in ranked[0].rationale
    assert "PCI-DSS" in ranked[0].rationale


def test_bare_ip_infra_ranks_below_web_when_included():
    ranked = prioritize(load_assets(), reachable_only=False)
    hostnames = [r.asset.hostname for r in ranked]
    # a reachable tier-1 web/API target outranks a bare-IP firewall
    assert hostnames.index("payments-api-01") < hostnames.index("fw-edge-01")


def test_tier4_devwiki_is_last_ish():
    ranked = prioritize(load_assets(), reachable_only=True)
    assert ranked[-1].asset.hostname == "dev-wiki-01"
