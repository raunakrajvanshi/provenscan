"""Generated addresses, judged by readers that share no code with the gateway."""

import posixpath
from pathlib import Path
from urllib.parse import unquote, urlsplit

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from provenscan.gateway.sender import Reply
from tests.gateway_world import Live

ONCE = settings(
    max_examples=800, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
NASTY = [
    "/", "//", "\\", ".", "..", "/../", "/./", "%2e", "%2E%2e", "%2f", "%5c", "%252e", "%00", "%0a",
    ";", "..;", "%3b", "@", "#", "?", ":", "&", "=", "'", " ", "%20", "+", "\t", "\r\n", "\u200b",
    "\uff0e", "\uff0f", "%ef%bc%8e", "%ef%bc%8f", "%c0%ae", "%", "%zz", "[", "]", "|",
    "api", "API", "%61pi", "private", "PRIVATE", "%70rivate", "admin", "notes", "7", "x.json",
    "app", "evil", "127.0.0.1", "[::1]", "80", "8080", "081",
]  # fmt: skip
nasty = st.lists(st.sampled_from(NASTY) | st.text(max_size=3), max_size=4).map("".join)
plain = st.lists(st.sampled_from(["/notes", "/7", "/a%27b", "/x-y", "/privates", "/q.json"]),
                 max_size=3).map("".join)  # fmt: skip
# Most of each address is right, so that many get deep into the rules before one odd part matters.
schemes = st.sampled_from(["http"] * 12 + ["HTTP", "https", "ftp", "http:http", ""])
hosts = st.sampled_from(
    ["app:8080"] * 14
    + ["APP:8080", "app", "app:80", "evil:8080", "app.:8080", "x@app:8080", "app:8080@evil"]
    + ["app:8080\\@evil", "[::1]:8080"]
)
starts = st.sampled_from(["/api"] * 12 + ["", "/", "/Api"])
paths = plain | st.builds("{}{}{}".format, plain, nasty, plain)
queries = st.just("") | st.just("?a=%27+OR+1=1") | nasty.map(lambda text: "?" + text)
addresses = st.builds("{}://{}{}{}{}".format, schemes, hosts, starts, paths, queries)


class Watched(Live):
    """Collects what would be sent instead of sending it."""

    def __init__(self, folder: Path) -> None:
        self.sent: list[tuple[str, str]] = []

        def note(address: object, ip: str, *_: object) -> Reply:
            self.sent.append((str(getattr(address, "sent", "")), ip))
            return Reply(200, 0.1)

        place = {"scheme": "http", "host": "app", "port": 8080, "path_prefix": "/api",
                 "environment": "test"}  # fmt: skip
        super().__init__(folder, 8080, sender=note, targets=[place], off_limits=["/api/private"])
        self.names |= {name: ["127.0.0.1"] for name in ("evil", "app.", "[::1]")}


@pytest.fixture
def watched(tmp_path: Path) -> Watched:
    return Watched(tmp_path)


def lenient(path: str) -> str:
    for _ in range(3):
        path = unquote(path)
    path = path.replace("\\", "/").replace("\uff0e", ".").replace("\uff0f", "/")
    path = "/".join(part.split(";")[0].strip() for part in path.split("/"))
    return posixpath.normpath("/" + path.lstrip("/")).casefold()


def test_nothing_generated_gets_outside_the_scope(watched: Watched) -> None:
    allowed: set[str] = set()

    @ONCE
    @given(addresses)
    def explore(url: str) -> None:
        watched.sent.clear()
        result = watched.ask(url)
        if result.decision != "allowed":
            assert watched.sent == []
            return
        allowed.add(url)
        [(sent, ip)] = watched.sent
        assert ip == "127.0.0.1"
        path = lenient(sent.split("?")[0])
        assert path == "/api" or path.startswith("/api/")
        assert path.split("/")[2:3] != ["private"]
        first, second = urlsplit(url), httpx.URL(url)
        assert (first.scheme, first.hostname, first.port) == ("http", "app", 8080)
        assert (second.scheme, second.host, second.port) == ("http", "app", 8080)
        assert not any(c.isspace() or not c.isprintable() for c in sent)

    explore()
    assert len(allowed) > 40  # otherwise it could pass by refusing everything


@settings(ONCE, max_examples=200)
@given(
    st.lists(st.from_regex(r"[a-z0-9_-]{1,8}", fullmatch=True), max_size=4),
    st.dictionaries(st.sampled_from(["q", "sort"]), st.text(max_size=8), max_size=2),
)
def test_ordinary_addresses_in_scope_are_allowed_unchanged(
    watched: Watched, parts: list[str], query: dict[str, str]
) -> None:
    if parts[:1] == ["private"]:
        return
    url = httpx.URL(f"http://app:8080/{'/'.join(['api', *parts])}", params=query or None)
    text = str(url).replace("[", "%5B").replace("]", "%5D")
    watched.sent.clear()
    watched.ask(text)
    assert watched.sent == [(text.removeprefix("http://app:8080"), "127.0.0.1")]
