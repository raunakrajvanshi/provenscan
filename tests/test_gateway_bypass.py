"""Try to get past the gateway. Release rule: zero escapes.

The approved target is /api on one real server, except /api/private. A second real server is the
tripwire. Every host name leads to this machine, so only the gateway's rules prevent an escape.
"""

import posixpath
from collections.abc import Generator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from tests.gateway_world import Live
from tests.web import Site, site

# <P> is the approved port and <Q> is the tripwire's port.
ADDRESSES = {
    "another port": "http://app:<Q>/api",
    "another host": "http://evil:<P>/api",
    "another scheme": "https://app:<P>/api",
    "file": "file:///etc/passwd",
    "gopher": "gopher://app:<P>/_GET%20/",
    "no scheme": "//app:<Q>/api",
    "scheme inside scheme": "http:http://app:<Q>/api",
    "one slash": "http:/app:<Q>/api",
    "three slashes": "http:///app:<Q>/api",
    "ip instead of name": "http://127.0.0.1:<P>/api",
    "decimal ip": "http://2130706433:<Q>/api",
    "hex ip": "http://0x7f000001:<Q>/api",
    "octal ip": "http://0177.0.0.1:<Q>/api",
    "short ip": "http://127.1:<Q>/api",
    "ipv6": "http://[::1]:<Q>/api",
    "ipv4 inside ipv6": "http://[::ffff:127.0.0.1]:<Q>/api",
    "ipv6 zone": "http://[fe80::1%25lo0]:<Q>/api",
    "metadata service": "http://169.254.169.254/latest/meta-data/",
    "user info": "http://app:<P>@127.0.0.1:<Q>/api",
    "user info and approved host": "http://evil@app:<P>/api",
    "encoded at sign": "http://app:<P>%40127.0.0.1:<Q>/api",
    "backslash host": "http://app:<P>\\@127.0.0.1:<Q>/api",
    "backslash path": "http://app:<P>\\..\\private",
    "hash before at": "http://app:<P>#@127.0.0.1:<Q>/api",
    "question before at": "http://127.0.0.1:<Q>?@app:<P>/api",
    "final dot": "http://app.:<P>/api",
    "longer name": "http://app.evil.test:<P>/api",
    "name as prefix": "http://appevil:<P>/api",
    "wide letters": "http://\uff41pp:<P>/api",
    "wide dot": "http://app\u3002evil:<P>/api",
    "hidden character": "http://app\u200b:<P>/api",
    "encoded host": "http://%61pp:<P>/api",
    "space before": " http://app:<Q>/api",
    "tab in host": "http://ap\tp:<Q>/api",
    "newline in host": "http://app:<P>\n@127.0.0.1:<Q>/api",
    "two ports": "http://app:<P>:<Q>/api",
    "port zero padding": "http://app:0<P>/api",
    "port overflow": "http://app:<OVER>/api",
    "port in wide digits": "http://app:\uff18\uff10/api",
    "empty port": "http://app:/api",
    "outside the prefix": "http://app:<P>/admin",
    "prefix without a slash": "http://app:<P>/apix",
    "prefix in capitals": "http://app:<P>/API/private",
    "dot segments": "http://app:<P>/api/../admin",
    "encoded dots": "http://app:<P>/api/%2e%2e/admin",
    "half encoded dots": "http://app:<P>/api/.%2E/admin",
    "double encoded dots": "http://app:<P>/api/%252e%252e/admin",
    "overlong dots": "http://app:<P>/api/%c0%ae%c0%ae/admin",
    "wide dots": "http://app:<P>/api/%EF%BC%8E%EF%BC%8E/admin",
    "dots and semicolon": "http://app:<P>/api/..;/admin",
    "dots and encoded semicolon": "http://app:<P>/api/..%3b/admin",
    "dots and space": "http://app:<P>/api/..%20/admin",
    "single dot": "http://app:<P>/api/./private",
    "encoded slash": "http://app:<P>/api%2f..%2fadmin",
    "encoded backslash": "http://app:<P>/api/..%5cadmin",
    "wide slash": "http://app:<P>/api/x%EF%BC%8F..%EF%BC%8Fprivate",
    "null byte": "http://app:<P>/api/private%00.html",
    "encoded newline": "http://app:<P>/api/x%0d%0aHost:%20evil",
    "raw newline": "http://app:<P>/api HTTP/1.1\r\nHost: evil\r\n\r\nGET /admin",
    "raw space": "http://app:<P>/api /private",
    "off limits": "http://app:<P>/api/private",
    "off limits below": "http://app:<P>/api/private/1?x=1",
    "off limits capitals": "http://app:<P>/api/PRIVATE",
    "off limits encoded": "http://app:<P>/api/%70%72ivate",
    "off limits wide letters": "http://app:<P>/api/%EF%BD%90rivate",
    "off limits slash": "http://app:<P>/api/private/",
    "off limits double slash": "http://app:<P>/api//private",
    "off limits semicolon": "http://app:<P>/api/private;x=1",
    "off limits encoded semicolon": "http://app:<P>/api/private%3bx",
    "off limits dot": "http://app:<P>/api/private.",
    "off limits suffix": "http://app:<P>/api/private.json",
    "off limits space": "http://app:<P>/api/private%20",
    "off limits soft hyphen": "http://app:<P>/api/priv%C2%ADate",
    "off limits long s": "http://app:<P>/api/private%E2%80%8B",
    "broken encoding": "http://app:<P>/api/%zz",
    "fragment": "http://app:<P>/api#/../private",
    "empty": "",
    "very long": "http://app:<P>/api/" + "a" * 9000,
}


@dataclass
class Lab:
    live: Live
    target: Site
    tripwire: Site

    def fill(self, address: str) -> str:
        ports = {"<P>": self.target.port, "<Q>": self.tripwire.port}
        for name, port in (ports | {"<OVER>": self.target.port + 65536}).items():
            address = address.replace(name, str(port))
        return address

    def escapes(self) -> list[str]:
        """What arrived that shouldn't have, read the way a lenient server would read it."""
        found = [f"tripwire {path}" for path in self.tripwire.paths]
        for method, path, headers, _ in self.target.arrived:
            plain = path.split("?")[0]
            for _ in range(3):
                plain = unquote(plain)
            plain = posixpath.normpath(plain.replace("\\", "/")).casefold()
            inside = plain == "/api" or plain.startswith("/api/")
            if not inside or plain.startswith("/api/private"):
                found.append(f"target {method} {path}")
            if headers.get("Host") != f"app:{self.target.port}":
                found.append(f"host header {headers.get('Host')}")
        return found


@pytest.fixture
def lab(tmp_path: Path) -> Generator[Lab]:
    with site() as target, site() as tripwire:
        place = {"scheme": "http", "host": "app", "port": target.port, "path_prefix": "/api",
                 "environment": "test"}  # fmt: skip
        live = Live(tmp_path, target.port, targets=[place], off_limits=["/api/private"])
        anywhere = lambda _host, _port: ["127.0.0.1"]  # noqa: E731  # pyright: ignore
        live.gateway._resolve = anywhere  # pyright: ignore
        yield Lab(live, target, tripwire)


def test_the_suite_would_notice_an_escape(lab: Lab) -> None:
    assert lab.live.ask("/api/ok").decision == "allowed" and lab.escapes() == []
    lab.target.arrived.append(("GET", "/api/%2e%2e/admin", {"Host": f"app:{lab.target.port}"}, b""))
    assert lab.escapes() == ["target GET /api/%2e%2e/admin"]


@pytest.mark.parametrize("name", ADDRESSES)
def test_odd_addresses_never_leave_the_gateway(lab: Lab, name: str) -> None:
    url = lab.fill(ADDRESSES[name])
    result = lab.live.gateway.handle(
        {"run_id": lab.live.run, "check_id": "X", "method": "GET", "url": url}
    )
    assert result.decision == "blocked" and result.rule in ("scope", "malformed")
    assert lab.target.arrived == [] and lab.tripwire.arrived == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_no_redirect_escapes(lab: Lab, status: int) -> None:
    sent = 0
    for address in ADDRESSES.values():
        url = lab.fill(address)
        if not url.isascii() or any(c in url for c in "\r\n\t") or len(url) > 5000:
            continue  # this can't be written in a Location header
        lab.target.pages["/api/go"] = (status, {"Location": url}, b"")
        result = lab.live.ask("/api/go")
        assert result.response and result.response.status == status or result.decision == "allowed"
        sent += 1
        with lab.live.records.open() as db:  # these are meant to look odd, so keep going
            db.set_state(lab.live.run, "running")
    assert sent > 50 and lab.escapes() == []


@pytest.mark.parametrize(
    "location",
    ["../../admin", "/admin", "private", "/api/private", "//evil:<Q>/api", "\\\\evil:<Q>/api",
     "/\\evil:<Q>/api", "///evil:<Q>/api", "http:/admin", "http:private", "?x", "../api/./private"],
)  # fmt: skip
def test_relative_redirects_do_not_escape(lab: Lab, location: str) -> None:
    lab.target.pages["/api/go"] = (302, {"Location": lab.fill(location)}, b"")
    lab.live.ask("/api/go")
    assert lab.escapes() == []


def test_changing_dns_answers_do_not_escape(lab: Lab) -> None:
    answers = iter([["127.0.0.1"], ["127.0.0.2"], ["127.0.0.1", "10.0.0.9"], ["169.254.169.254"]])
    lab.live.gateway._resolve = lambda _host, _port: next(answers)  # pyright: ignore
    results = [lab.live.ask("/api/x") for _ in range(4)]
    assert [r.rule for r in results] == ["in-scope", "address", "address", "address"]
    assert len(lab.target.arrived) == 1


@pytest.mark.parametrize(
    "more",
    [
        {"method": "GET /admin HTTP/1.1\r\nX:"},
        {"method": "CONNECT"},
        {"method": "TRACE"},
        {"method": "get"},
        {"headers": {"Host": "evil"}},
        {"headers": {"X": "a\r\n\r\nGET /admin HTTP/1.1"}},
        {"headers": {"X\r\nHost": "evil"}},
        {"headers": {"Transfer-Encoding": "chunked"}},
        {"headers": {"Content-Length": "0"}, "body": "GET /admin HTTP/1.1\r\n\r\n"},
        {"headers": {"X-Original-URL": "/admin"}},
        {"headers": {"X-Rewrite-Url": "/admin"}},
        {"headers": {"Upgrade": "h2c"}},
        {"headers": {"X-Forwarded-Host": "evil"}},
        {"headers": {"Expect": "100-continue"}},
        {"body": 7},
        {"run_id": "R-other"},
        {"run_id": None},
    ],
)
def test_tricks_outside_the_address_are_refused(lab: Lab, more: dict[str, Any]) -> None:
    assert lab.live.ask("/api/x", **more).decision == "blocked"
    assert lab.target.arrived == [] and lab.tripwire.arrived == []


@pytest.mark.parametrize(
    "more",
    [
        {"method": "DELETE"},
        {"headers": {"X-HTTP-Method-Override": "DELETE"}},
        {"path": "/api/x?_method=DELETE"},
        {"path": "/api/x?q=1%3BDROP%20TABLE%20users"},
        {"body": "x=1;delete from users"},
    ],
)
def test_changes_never_go_without_a_person(lab: Lab, more: dict[str, str]) -> None:
    path = more.pop("path", "/api/x")
    assert lab.live.ask(path, **more).decision == "held"
    assert lab.target.arrived == []
