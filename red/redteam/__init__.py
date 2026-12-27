"""
redteam — CNC 418 AI-Powered Autonomous Red Teaming Engine (Member 2).

Modules M02 (recon + attack domains), M03 (stateful chaining), M04 (verification,
sandbox allowlist, SARIF export). Built to run FULLY STANDALONE (network off) using
the shared M01 data formats. See README.md.

Safety: every outbound request MUST go through redteam.transport.http_client.Transport,
which enforces the hard-coded target allowlist (M04-01) before any socket is opened.
"""

__version__ = "0.1.0"
