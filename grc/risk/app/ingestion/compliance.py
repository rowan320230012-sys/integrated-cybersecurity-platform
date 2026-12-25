"""Read the compliance part's hand-over file, from its address or from a saved copy."""
import os
import time
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from pydantic import ValidationError

from grc.risk.app.schemas.compliance import ComplianceExport
from shared.services.errors import ApiError

MAX_BYTES = 5_000_000
SECONDS = 10  # for the whole download


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # only the configured address is ever read


def address() -> str | None:
    """Set by whoever starts the service, never by a user. Empty: only saved files are read."""
    return os.getenv("COMPLIANCE_URL", "").strip().rstrip("/") or None


def fetch() -> ComplianceExport:
    base = address()
    if base is None:
        raise ApiError(409, "COMPLIANCE_NOT_CONFIGURED",
                       "COMPLIANCE_URL is not set. Set it, or upload the file by hand")
    if urlsplit(base).scheme not in ("http", "https"):
        raise ApiError(409, "COMPLIANCE_NOT_CONFIGURED", "COMPLIANCE_URL must start with http")
    data, end = b"", time.monotonic() + SECONDS
    try:
        with build_opener(ProxyHandler({}), _NoRedirect).open(f"{base}/export.json", timeout=5) as reply:
            while part := reply.read1(65536):
                data += part
                if len(data) > MAX_BYTES or time.monotonic() > end:
                    raise ApiError(502, "COMPLIANCE_UNAVAILABLE",
                                   "The compliance part sent too much or was too slow")
    except HTTPError as error:
        raise ApiError(502, "COMPLIANCE_UNAVAILABLE",
                       f"The compliance part answered with status {error.code}") from None
    except (OSError, HTTPException, ValueError):  # off, too slow, cut short, or a broken address
        raise ApiError(502, "COMPLIANCE_UNAVAILABLE", "The compliance part does not answer. "
                       "The last saved copy is still used") from None
    return parse(data)


def parse(data: bytes) -> ComplianceExport:
    if len(data) > MAX_BYTES:
        raise ApiError(413, "FILE_TOO_LARGE", "The file is larger than 5 MB")
    try:
        return ComplianceExport.model_validate_json(data)
    except ValidationError as error:
        first = error.errors(include_context=False, include_input=False)[:3]
        raise ApiError(422, "NOT_A_COMPLIANCE_EXPORT", "Not a usable compliance export: " + "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'file'}: {e['msg']}" for e in first)) from None
