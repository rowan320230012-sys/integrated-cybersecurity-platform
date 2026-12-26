"""Remove exercise tags before detection or ML sees an event (SRS DEP-02).

shared.tagging.strip_tags() handles the plain header and dictionary forms. This
module also handles snake_case, URL-encoded, escaped-JSON, auditd hex,
name/value, braces and command-line forms, then calls strip_tags() as a last check.

A value is removed only if it looks like a real tag value (a UUID or a known
stage). Otherwise an attacker could type "X-Attack-Stage:" as a user name and make
the cleaner delete the words that follow, hiding the event from the parser.

Limit: other encodings (for example base64) are not decoded. The model in a later
stage must also use only a fixed list of behaviour features.
"""
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

from shared.tagging import AttackStage, strip_tags

_NAME = r"(?:http[-_]?)?(?:x[-_]?)?(?:exercise[-_]?run[-_]?id|attack[-_]?stage)"
_UUID = r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}"
_STAGES = "|".join(sorted((s.value for s in AttackStage), key=len, reverse=True))
_NAME_RE = re.compile(_NAME, re.IGNORECASE)
_TAG_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?P<name>{_NAME})(?![A-Za-z0-9])"
    r"(?:(?:[\"'\\]*[ \t]*(?:=>|[:=])[ \t]*[\"'\\]*"          # name: value   name="value"
    r"|[\"'][ \t]*,[ \t]*(?:[\"']value[\"'][ \t]*:[ \t]*)?[\"'])"  # "name","value":"..."
    rf"(?P<value>{_UUID}|(?:{_STAGES}))(?![A-Za-z0-9])[\"'\\]*)?",
    re.IGNORECASE)
# "name: {id}", "NAME id", "--name id" and auditd's a1="--name" a2="id" are first written as name=id
_LOOSE_RE = re.compile(
    rf"(?<![A-Za-z0-9])({_NAME})[^A-Za-z0-9]{{1,8}}(?:a\d+=[\"']?)?({_UUID}|{_STAGES})(?![A-Za-z0-9])",
    re.IGNORECASE)
# A whole field value that is a real tag value, maybe with spaces, quotes or braces around it
_VALUE_RE = re.compile(rf"[^A-Za-z0-9]*({_UUID}|{_STAGES})[^A-Za-z0-9]*", re.IGNORECASE)
_ID_RE = re.compile(rf"(?<![A-Za-z0-9]){_UUID}(?![A-Za-z0-9])", re.IGNORECASE)   # not part of a longer hash
_HEX_FIELD = re.compile(r"(?<==)(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z-])")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DROP = object()


@dataclass(frozen=True)
class Tags:
    """Correlation metadata, for scoring only. Never part of an Event."""

    run_ids: tuple[str, ...] = ()
    stages: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.run_ids or self.stages)


def _decode(text: str) -> str:
    """Undo URL encoding and backslash escapes (at most three layers)."""
    for _ in range(3):
        decoded = _ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), unquote(text))
        decoded = decoded.replace('\\"', '"').replace("\\\\", "\\")
        if decoded == text:
            break
        text = decoded
    return text


class _Cleaner:
    def __init__(self, known_run_ids: Iterable[str]):
        self.known = {r.lower() for r in known_run_ids if re.fullmatch(_UUID, r, re.I)}
        self.run_ids: dict[str, None] = {}   # dicts keep order and drop repeats
        self.stages: dict[str, None] = {}

    def _record(self, name: str, value: str) -> None:
        is_stage = "stage" in name.lower()
        (self.stages if is_stage else self.run_ids)[value.lower()] = None

    def _has_tag(self, text: str) -> bool:
        low = text.lower()
        return bool(_NAME_RE.search(text)) or any(r in low for r in self.known)

    def _remove(self, match: re.Match) -> str:
        if match["value"]:
            self._record(match["name"], match["value"])
        return ""

    def text(self, value: str) -> str:
        """Return the text unchanged unless it holds a tag, plain or encoded."""

        def open_hex(match: re.Match) -> str:
            inner = bytes.fromhex(match[0]).decode("utf-8", "replace")
            inner = _decode(_CONTROL.sub(" ", inner))
            return f'"{inner}"' if self._has_tag(inner) else match[0]

        opened = _HEX_FIELD.sub(open_hex, value)
        decoded = _decode(opened)
        if not self._has_tag(decoded):
            return value
        paired = _LOOSE_RE.sub(r"\1=\2", _CONTROL.sub(" ", decoded))
        cleaned = _TAG_RE.sub(self._remove, paired)
        for run_id in self.known | set(self.run_ids):   # the same ID without its name
            if re.fullmatch(_UUID, run_id, re.I):
                cleaned = re.sub(re.escape(run_id), "", cleaned, flags=re.IGNORECASE)
        return strip_tags(cleaned)

    def walk(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            name = value.get("name") or value.get("key") or value.get("header")
            if "value" in value and self._is_name(name):
                kept = self._tagged(name, value["value"])
                if kept is _DROP:
                    return _DROP
                value = value | {"value": kept}
            result = {}
            for key, item in value.items():
                if isinstance(key, str) and _NAME_RE.search(_decode(key)):
                    item = self._tagged(key, item)
                else:
                    item = self.walk(item)
                if item is not _DROP:
                    result[key] = item
            return result
        if isinstance(value, (list, tuple)):
            if len(value) == 2 and self._is_name(value[0]):
                kept = self._tagged(value[0], value[1])
                if kept is _DROP:
                    return _DROP
                value = type(value)((value[0], kept))
            items = [self.walk(item) for item in value]
            return type(value)(item for item in items if item is not _DROP)
        return value

    @staticmethod
    def _is_name(name) -> bool:
        return isinstance(name, str) and bool(_NAME_RE.fullmatch(_decode(name).strip()))

    def _tagged(self, name: str, value):
        """The value stored under a tag name: _DROP for a real tag value, everything else is kept."""
        if isinstance(value, dict):
            kept = {k: v for k, item in value.items() if (v := self._tagged(name, item)) is not _DROP}
            return kept if kept or not value else _DROP
        if isinstance(value, (list, tuple)):
            kept = [v for item in value if (v := self._tagged(name, item)) is not _DROP]
            return type(value)(kept) if kept or not value else _DROP
        text = _decode(str(value))
        if match := _VALUE_RE.fullmatch(text):
            self._record(name, match[1])
            return _DROP
        if "stage" not in name.lower():
            for run_id in _ID_RE.findall(text):   # an ID with other text around it
                self._record(name, run_id)
                self.known.add(run_id.lower())
        return self.walk(value)


def sanitize(value, known_run_ids: Iterable[str] = ()):
    """Return (clean_copy, Tags) for a string, dict, list or tuple."""
    cleaner = _Cleaner(known_run_ids)
    clean = cleaner.walk(value)
    return (None if clean is _DROP else clean), Tags(tuple(cleaner.run_ids),
                                                     tuple(cleaner.stages))
