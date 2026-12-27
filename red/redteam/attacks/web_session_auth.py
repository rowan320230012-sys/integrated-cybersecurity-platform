"""
M02-02 (part) — session fixation & insecure session-cookie flags (verified, M04-02).

The handout/SRS M02-02 lists "session fixation/hijacking" explicitly. These are proven by
OBSERVED behaviour, never guessed:

  * Session fixation (CWE-384): get a session id BEFORE authenticating, then log in while
    presenting that same id. If the server keeps (does not rotate) the id across the
    privilege change, an attacker who planted the id into a victim's browser now shares the
    victim's authenticated session. Proof = pre-auth id == post-auth id AND login succeeded.

  * Insecure cookie flags (CWE-1004 / CWE-614 / CWE-1275): the session cookie is set without
    HttpOnly (readable by XSS -> theft/hijacking), without Secure (sent over plain HTTP), and
    without SameSite (CSRF-able). Proof = the literal Set-Cookie header.

State carries across the two requests via the shared SessionMemory + allowlist transport,
so this also exercises M03-01 (the cookie learned in step 1 is replayed in step 2).
"""

from __future__ import annotations

import re

from ..verify.results import Candidate, Evidence, VerificationResult
from .base import AttackContext, AttackModule

# Credentials we legitimately control in the synthetic scenario (the attacker's own account).
_USER = "s.customer"
_PASS = "hunter2"
_LOGIN = "/login"


def _session_id(set_cookie: str) -> str | None:
    m = re.search(r"session=([^;]+)", set_cookie or "")
    return m.group(1) if m else None


class SessionSecurityModule(AttackModule):
    name = "web_session_auth"
    vectors = ("session_fixation", "insecure_cookie")

    def run(self, ctx: AttackContext) -> list[Candidate]:
        out: list[Candidate] = []
        base = ctx.base_url.rstrip("/")

        # Step 1 — obtain a pre-authentication session id.
        r_pre = ctx.transport.get(f"{base}{_LOGIN}", stage="recon")
        pre_cookie = r_pre.headers.get("Set-Cookie", "")
        pre_sid = _session_id(pre_cookie)
        if pre_sid is None:
            ctx.memory.note("session-auth: no session cookie issued at /login; skipping")
            return out

        # --- insecure cookie flags (header inspection) ---
        low = pre_cookie.lower()
        missing = [flag for flag, present in (
            ("HttpOnly", "httponly" in low),
            ("Secure", "secure" in low),
            ("SameSite", "samesite" in low),
        ) if not present]
        if "HttpOnly" in missing:
            out.append(Candidate(
                vector="insecure_cookie",
                asset_id=ctx.asset.asset_id,
                title="Session cookie set without HttpOnly/Secure/SameSite",
                description=(
                    f"The session cookie on {ctx.asset.hostname} is issued without the "
                    f"{', '.join(missing)} attribute(s). Without HttpOnly it is readable by "
                    f"JavaScript (any XSS becomes session theft); without Secure it can leak "
                    f"over plain HTTP; without SameSite it is exposed to CSRF."
                ),
                cwe="CWE-1004",
                stride="information_disclosure",
                mitre_attack_id="T1539",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                cvss_score=6.5,
                severity="medium",
                poc=f"GET {base}{_LOGIN} -> Set-Cookie: {pre_cookie}  (missing: {', '.join(missing)})",
                verification=VerificationResult(
                    True,
                    "Set-Cookie header inspection (required cookie attributes absent)",
                    [Evidence(request=f"GET {base}{_LOGIN}",
                              observation=f"Set-Cookie lacked: {', '.join(missing)}")],
                ),
            ))

        # Step 2 — authenticate while presenting the pre-auth id; check for rotation.
        ctx.memory.note(f"session-auth: pre-auth session id = {pre_sid}")
        r_login = ctx.transport.post(
            f"{base}{_LOGIN}", stage="exploitation",
            json={"username": _USER, "password": _PASS},
        )
        login_ok = r_login.ok and '"status": "ok"' in r_login.text.replace("'", '"')
        post_sid = _session_id(r_login.headers.get("Set-Cookie", "")) or ctx.memory.cookies.get("session")

        if login_ok and post_sid is not None and post_sid == pre_sid:
            ctx.memory.note(f"session fixation proven: id {pre_sid} survived authentication")
            out.append(Candidate(
                vector="session_fixation",
                asset_id=ctx.asset.asset_id,
                title="Session fixation: session id not rotated on authentication",
                description=(
                    f"{ctx.asset.hostname} reuses the pre-authentication session id after a "
                    f"successful login instead of issuing a fresh one. An attacker who fixes a "
                    f"known session id in a victim's browser (e.g. via a crafted link) then "
                    f"shares the victim's authenticated session once they log in."
                ),
                cwe="CWE-384",
                stride="spoofing",
                mitre_attack_id="T1539",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                cvss_score=8.1,
                severity="high",
                poc=(
                    f"1) GET {base}{_LOGIN}            -> Set-Cookie session={pre_sid}\n"
                    f"2) POST {base}{_LOGIN} (valid creds, Cookie session={pre_sid})\n"
                    f"   -> still session={post_sid} (unchanged) while now authenticated as {_USER}"
                ),
                verification=VerificationResult(
                    True,
                    "pre-auth vs post-auth session-id comparison (id unchanged across privilege change)",
                    [Evidence(
                        request=f"GET then POST {base}{_LOGIN}",
                        observation=f"pre-auth id={pre_sid} == post-auth id={post_sid}; login status ok",
                    )],
                    detail="no session rotation on authentication",
                ),
            ))
        else:
            ctx.memory.mark_failed("session_fixation")
            ctx.memory.note(
                f"session fixation not proven (login_ok={login_ok}, pre={pre_sid}, post={post_sid})")
        return out
