"""A digital seal (HMAC-SHA256) that shows if a signed decision was changed later.

It proves that the content is the same as when this service sealed it. It does not
prove who the person was: the CISO key belongs to a role, and the name is typed.
"""
import hashlib
import hmac
import json


def make_seal(content: dict, key: str) -> str:
    text = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


def seal_matches(content: dict, key: str, seal: str) -> bool:
    return hmac.compare_digest(make_seal(content, key).encode(), seal.encode())
