"""A small web filter used as a virtual patch in the lab (SRS M07-04). One rule for SQL injection.

It stops the known request until the application is fixed. It does not replace the fix, and other spellings of the
attack may pass it.
"""
import re
from urllib.parse import unquote_plus

RULES = {
    "SQLI-1": re.compile(r"""['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+|['"]\s*;|\bunion\b.{0,40}\bselect\b""",
                         re.IGNORECASE | re.DOTALL),
}


def matching_rule(request_target: str) -> str | None:
    """The rule that matches a path with its query, decoded up to twice, or None."""
    text = request_target
    for _ in range(3):
        for name, pattern in RULES.items():
            if pattern.search(text):
                return name
        text = unquote_plus(text)
    return None
