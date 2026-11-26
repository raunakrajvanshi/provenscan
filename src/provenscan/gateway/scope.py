"""Is this exact address one the owner approved?

Programs disagree about odd addresses, and that disagreement is how filters are bypassed. So this
doesn't try to understand odd addresses: anything that isn't plain is refused. What's checked here
is sent byte for byte.
"""

import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from provenscan.consent.models import Target
from provenscan.consent.service import ConsentDecision, ConsentService
from provenscan.gateway.models import Blocked

METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_PORTS = {"http": 80, "https": 443}
_TEXT = r"(?:[A-Za-z0-9._~!$&'()*+,=:@/-]|%[0-9A-Fa-f]{2})"  # ; is left out on purpose
_URL = re.compile(
    rf"(https?)://(\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{{0,4}}))?"
    rf"(/{_TEXT}*)?(?:\?((?:{_TEXT}|[;?])*))?",
)
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{0,8000}")
# These change where a request goes, how it's read, or who it seems to come from.
_HEADERS_REFUSED = re.compile(
    r"host|connection|keep-alive|te|trailer|transfer-encoding|content-length|upgrade|expect|via"
    r"|accept-encoding|forwarded|proxy-.*|x-forwarded-.*|x-original-.*|x-rewrite-.*|x-host|x-real-ip",
)


@dataclass(frozen=True)
class Address:
    scheme: str
    host: str
    port: int
    path: str
    """Exactly as it will be sent."""
    query: str | None

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @property
    def sent(self) -> str:
        return self.path if self.query is None else f"{self.path}?{self.query}"


def parse_url(url: str) -> Address:
    scheme, separator, rest = url.partition("://")
    authority, slash, tail = rest.partition("/")
    # Only the scheme and host ignore capitals.
    plain = _URL.fullmatch(f"{scheme.lower()}{separator}{authority.lower()}{slash}{tail}")
    if plain is None or not url.isascii():
        raise Blocked("scope", "the address isn't in a plain, exact form")
    scheme, host, port, path, query = plain.groups()
    number = int(port) if port else _PORTS[scheme]
    if number > 65535:
        raise Blocked("scope", "the address isn't in a plain, exact form")
    return Address(scheme, host, number, path or "/", query)


def _segments(path: str) -> list[str]:
    """Read a path as a careless server might, or refuse one that could be read in two ways."""
    try:
        text = unquote_to_bytes(path).decode()
    except UnicodeDecodeError:
        raise Blocked("scope", "the path isn't valid text") from None
    plain = unicodedata.normalize("NFKC", text)
    hidden = any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in plain)
    if hidden or re.search(r"[\\%]", plain) or plain.count("/") != path.count("/"):
        raise Blocked("scope", "the path has hidden or doubly encoded characters")
    parts = [part.split(";")[0].strip(" .").casefold() for part in plain.split("/")[1:]]
    # An empty part is a double slash, a dot segment or only spaces. One final slash is normal.
    if not all(parts[:-1]) or (parts[-1] == "" and plain[-1] != "/"):
        raise Blocked("scope", "the path has empty or dot segments")
    return [part for part in parts if part]


def _covers(prefix: str, path: str) -> bool:
    start = prefix.rstrip("/")
    return path == start or path.startswith(start + "/")


def check_consent(service: ConsentService, consent_id: str) -> ConsentDecision:
    decision = service.check(consent_id)
    if not decision.allowed:
        raise Blocked("consent", decision.reason)
    return decision


def check_scope(address: Address, targets: Iterable[Target], off_limits: Iterable[str]) -> None:
    segments = _segments(address.path)
    decoded = unquote_to_bytes(address.path).decode()
    place = (address.scheme, address.host, address.port)
    if not any(
        place == (target.scheme, target.host, target.port) and _covers(target.path_prefix, decoded)
        for target in targets
    ):
        raise Blocked("scope", "the owner hasn't approved this address")
    for item in off_limits:
        banned = _segments(item)
        start = segments[: len(banned)]
        # Some servers also answer /health.json with /health.
        if start == banned or (
            banned
            and start[:-1] == banned[:-1]
            and len(start) == len(banned)
            and start[-1].startswith(banned[-1] + ".")
        ):
            raise Blocked("scope", "the owner has put this address off limits")


def check_headers(headers: Mapping[str, str]) -> None:
    names = [name.lower() for name in headers]
    if len(set(names)) != len(names):
        raise Blocked("headers", "a header is repeated")
    for name, value in headers.items():
        if not _HEADER_NAME.fullmatch(name) or not _HEADER_VALUE.fullmatch(value):
            raise Blocked("headers", "a header isn't in a plain form")
        if _HEADERS_REFUSED.fullmatch(name.lower()):
            raise Blocked("headers", f"the {name.lower()} header isn't allowed")


def check_method(method: str) -> None:
    if method not in METHODS:
        raise Blocked("method", "this method isn't allowed")
