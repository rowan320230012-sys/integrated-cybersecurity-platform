"""Remove exercise tags from one Windows event with blue.sanitize (SRS DEP-02).

Each value is cleaned alone, not the whole XML: sanitize() also decodes tagged text, and a decoded
"<" would break the event. A value without a tag is not touched.
"""
import base64
import re
from collections.abc import Iterable
from html import unescape
from uuid import UUID
from xml.sax.saxutils import escape

from blue.sanitize import _NAME as _TAG_NAME, _UUID, Tags, sanitize

_VALUE = re.compile(r"<(?P<tag>[\w:.-]+)(?P<attributes>[^<>]*)>(?P<text>[^<]*|<!\[CDATA\[(?P<cdata>(?s:.*?))\]\]>)</(?P=tag)>")
_NAME = re.compile(r"""\bName=["']([^"']*)["']""")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_ID = re.compile(_UUID, re.IGNORECASE)
# A registry write (Sysmon 13, Security 4657) has the name and the data in two fields
_REGISTRY_ID = re.compile(rf"""Name=["'](?:TargetObject|ObjectValueName)["']>[^<]*{_TAG_NAME}<"""
                          rf"""(?s:.*?)Name=["'](?:Details|NewValue)["']>[^<]*?({_UUID})""", re.IGNORECASE)
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def clean_event(raw: str, known_run_ids: Iterable[str] = ()) -> tuple[str, Tags]:
    """Return the event XML without exercise tags, and the tags for scoring.

    Call it twice, as collect_text() does: first to learn the run IDs, then with all of them.
    """
    known = [form for run_id in known_run_ids if _ID.fullmatch(run_id)
             for form in (str(UUID(run_id)), UUID(run_id).hex)]   # with and without hyphens
    run_ids: dict[str, None] = dict.fromkeys(i.lower() for i in _REGISTRY_ID.findall(raw))
    stages: dict[str, None] = {}

    def open_base64(match: re.Match) -> str:
        """UTF-16 is what powershell -EncodedCommand uses. Opened only if it hides a tag."""
        for encoding in ("utf-16-le", "utf-8"):
            try:
                text = base64.b64decode(match[0], validate=True).decode(encoding)
            except ValueError:
                continue
            if sanitize(text, known)[0] != text:
                return text
        return match[0]

    def clean(match: re.Match) -> str:
        name = _NAME.search(match["attributes"])
        text = unescape(match["text"]) if match["cdata"] is None else match["cdata"]
        opened = _BASE64.sub(open_base64, text)
        pairs, tags = sanitize([(name[1] if name else match["tag"], opened)], known)
        for value in tags.run_ids:
            found = _ID.search(value)   # a field value can have spaces or braces around the ID
            run_ids[found[0].lower() if found else value] = None
        stages.update(dict.fromkeys(tags.stages))
        if not pairs:   # the field itself is a tag: <Data Name="X-Exercise-Run-ID">
            return ""
        if pairs[0][1] == text:
            return match[0]
        value = escape(_NOT_XML.sub(" ", pairs[0][1]))
        return f"<{match['tag']}{match['attributes']}>{value}</{match['tag']}>"

    return _VALUE.sub(clean, raw), Tags(tuple(run_ids), tuple(stages))
