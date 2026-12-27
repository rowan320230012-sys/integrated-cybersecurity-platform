"""
M02-02 (part) — session/transport misconfigurations, verified by response headers (M04-02).

  * CORS misconfig (CWE-942): the server reflects an arbitrary Origin AND sets
    Access-Control-Allow-Credentials: true. Proof = send a rogue Origin and observe it
    reflected with credentials allowed (lets a malicious site read authenticated responses).
  * Clickjacking (CWE-1021): no X-Frame-Options and no CSP frame-ancestors, so the page can
    be framed. Proof = inspect response headers.

These are deterministic header checks — the kind of finding the gate accepts because the
evidence is literally in the response, not inferred.
"""

from __future__ import annotations

from ..verify.results import Candidate, Evidence, VerificationResult
from .base import AttackContext, AttackModule

ROGUE_ORIGIN = "http://evil.attacker.example"


class SessionMisconfigModule(AttackModule):
    name = "web_session"
    vectors = ("cors", "clickjacking")

    def run(self, ctx: AttackContext) -> list[Candidate]:
        out: list[Candidate] = []
        base = ctx.base_url.rstrip("/")

        # --- CORS ---
        r = ctx.transport.get(base + "/", stage="recon", headers={"Origin": ROGUE_ORIGIN})
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
        if acao == ROGUE_ORIGIN and acac == "true":
            out.append(Candidate(
                vector="cors",
                asset_id=ctx.asset.asset_id,
                title="CORS misconfiguration: arbitrary Origin reflected with credentials",
                description=(
                    f"{ctx.asset.hostname} reflects any Origin into "
                    f"Access-Control-Allow-Origin and allows credentials, so a malicious "
                    f"site can read authenticated cross-origin responses."
                ),
                cwe="CWE-942",
                stride="information_disclosure",
                mitre_attack_id="T1190",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
                cvss_score=7.4,
                severity="high",
                poc=f"GET {base}/  with header 'Origin: {ROGUE_ORIGIN}'\n"
                    f"-> Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                verification=VerificationResult(
                    True,
                    "response-header inspection (rogue Origin reflected + credentials allowed)",
                    [Evidence(request=f"GET {base}/ (Origin: {ROGUE_ORIGIN})",
                              observation=f"ACAO={acao}, ACAC={acac}")],
                ),
            ))

        # --- Clickjacking ---
        xfo = r.headers.get("X-Frame-Options", "")
        csp = r.headers.get("Content-Security-Policy", "")
        framable = (not xfo) and ("frame-ancestors" not in csp.lower())
        if framable:
            out.append(Candidate(
                vector="clickjacking",
                asset_id=ctx.asset.asset_id,
                title="Clickjacking: missing X-Frame-Options / CSP frame-ancestors",
                description=(
                    f"{ctx.asset.hostname} sets neither X-Frame-Options nor a CSP "
                    f"frame-ancestors directive, so the page can be embedded in a hostile "
                    f"iframe for UI-redress attacks."
                ),
                cwe="CWE-1021",
                stride="tampering",
                mitre_attack_id="T1189",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                cvss_score=4.3,
                severity="low",
                poc=f"GET {base}/ response has no X-Frame-Options and no CSP frame-ancestors",
                verification=VerificationResult(
                    True,
                    "response-header inspection (no anti-framing headers present)",
                    [Evidence(request=f"GET {base}/",
                              observation=f"X-Frame-Options={xfo!r}, CSP={csp!r}")],
                ),
            ))
        return out
