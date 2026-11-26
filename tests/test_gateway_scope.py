from pathlib import Path

import pytest

from provenscan.consent.models import Target
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.gateway.models import Blocked
from provenscan.gateway.scope import (
    check_consent,
    check_headers,
    check_method,
    check_scope,
    parse_url,
)
from tests.consent_samples import OWNER, request

TARGET = Target(scheme="http", host="app", port=8080, path_prefix="/api", environment="test")


def check(url: str) -> str:
    address = parse_url(url)
    check_scope(address, [TARGET], ["/api/Private"])
    return address.sent


@pytest.mark.parametrize(
    ("url", "sent"),
    [
        ("http://app:8080/api", "/api"),
        ("http://app:8080/api/", "/api/"),
        ("HTTP://APP:8080/api/Notes/7", "/api/Notes/7"),
        ("http://app:8080/api/a?b=%27%20OR%201=1;--&c=/../x", "/api/a?b=%27%20OR%201=1;--&c=/../x"),
        ("http://app:8080/api/1%20OR%201=1", "/api/1%20OR%201=1"),
        ("http://app:8080/api/privates", "/api/privates"),
    ],
)
def test_approved_addresses_are_kept_exactly(url: str, sent: str) -> None:
    assert check(url) == sent


@pytest.mark.parametrize(
    "url",
    [
        "https://app:8080/api",
        "http://app/api",
        "http://app:8081/api",
        "http://app2:8080/api",
        "http://app.:8080/api",
        "http://app:8080/",
        "http://app:8080/API",
        "http://app:8080/apix",
        "http://app:8080/api/private",
        "http://app:8080/api/PRIVATE/1",
        "http://app:8080/api/%70rivate",
        "http://app:8080/api/private.json",
        "http://app:8080/api/private%20/x",
    ],
)
def test_other_schemes_hosts_ports_and_paths_are_refused(url: str) -> None:
    with pytest.raises(Blocked) as refused:
        check(url)
    assert refused.value.rule == "scope"


def test_default_ports_are_understood() -> None:
    assert parse_url("https://app/x").port == 443
    assert parse_url("http://app").sent == "/"


@pytest.mark.parametrize("name", ["Host", "transfer-encoding", "X-Original-URL", "Proxy-Foo"])
def test_headers_that_redirect_or_disguise_are_refused(name: str) -> None:
    with pytest.raises(Blocked, match="isn't allowed"):
        check_headers({name: "x"})


@pytest.mark.parametrize("headers", [{"A": "x\r\nHost: b"}, {"A b": "x"}, {"A": "1", "a": "2"}])
def test_malformed_headers_are_refused(headers: dict[str, str]) -> None:
    with pytest.raises(Blocked):
        check_headers(headers)


def test_ordinary_headers_and_methods_are_fine() -> None:
    check_headers({"Authorization": "Bearer x", "Content-Type": "application/json"})
    check_method("DELETE")
    for method in ("TRACE", "CONNECT", "PROPFIND"):
        with pytest.raises(Blocked):
            check_method(method)


def test_no_active_consent_means_no(tmp_path: Path) -> None:
    service = ConsentService(Store(tmp_path / "consent.db"))
    draft = service.create(request(), OWNER)
    for consent in ("C-unknown", draft.id):
        with pytest.raises(Blocked) as refused:
            check_consent(service, consent)
        assert refused.value.rule == "consent"
