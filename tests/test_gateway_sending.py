import pytest

from provenscan.gateway.addresses import Resolver, approved_address, pin
from provenscan.gateway.models import Blocked, Limits
from provenscan.gateway.scope import parse_url
from provenscan.gateway.sender import Reply, redirect, send
from tests.web import Site, site


def answers(*addresses: str) -> Resolver:
    def resolve(_host: str, _port: int) -> list[str]:
        return list(addresses)

    return resolve


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "fd00:ec2::254", "0.0.0.0",
     "224.0.0.1", "fe80::1", "::ffff:169.254.169.254"],
)  # fmt: skip
def test_the_gateway_itself_and_metadata_services_are_never_targets(address: str) -> None:
    with pytest.raises(Blocked, match="may be tested"):
        pin("app", 80, answers(address))
    with pytest.raises(Blocked):
        pin("app", 80, answers("10.0.0.5", address))


def test_a_changed_dns_answer_is_refused() -> None:
    pinned = pin("app", 80, answers("10.0.0.5", "10.0.0.6"))
    assert approved_address("app", 80, pinned, answers("10.0.0.6")) == "10.0.0.6"
    for now in (["10.0.0.7"], ["10.0.0.5", "10.0.0.7"]):
        with pytest.raises(Blocked, match="wasn't approved"):
            approved_address("app", 80, pinned, answers(*now))


def test_a_failed_lookup_is_refused() -> None:
    def fails(_host: str, _port: int) -> list[str]:
        raise OSError

    for resolve in (fails, answers()):
        with pytest.raises(Blocked):
            approved_address("app", 80, ["10.0.0.5"], resolve)


def _send(target: Site, path: str, method: str = "GET", limits: Limits | None = None) -> Reply:
    address = parse_url(f"http://no-such-host.invalid:{target.port}{path}")
    return send(address, "127.0.0.1", method, {"X-Test": "1"}, None, limits or Limits())


def test_it_connects_to_the_checked_address_and_sends_the_exact_text() -> None:
    odd = "/a%27b/%7e?q=%27+OR+1=1--&x='~;"
    with site() as target:
        reply = _send(target, odd)
    assert reply.status == 200 and reply.body == b"ok"
    [(_, path, headers, _)] = target.arrived
    assert path == odd
    assert headers["Host"] == f"no-such-host.invalid:{target.port}"
    assert headers["User-Agent"] == "ProvenScan"


def test_proxy_settings_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    with site() as target, site() as proxy:
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.port}")
        assert _send(target, "/").status == 200
    assert not proxy.arrived


def test_redirects_are_reported_and_not_followed() -> None:
    with site() as target, site() as other:
        target.pages["/go"] = (302, {"Location": f"http://127.0.0.1:{other.port}/"}, b"")
        reply = _send(target, "/go")
    assert reply.status == 302 and not other.arrived


def test_a_redirect_becomes_a_new_request() -> None:
    here = parse_url("http://app:8080/a/b?c")

    def hop(status: int, location: str, method: str = "POST") -> tuple[str, str, bool] | None:
        found = redirect(here, method, Reply(status, 0, {"location": location}))
        return found and (found.method, found.url, found.same_origin)

    assert hop(302, "/x") == ("GET", "http://app:8080/x", True)
    assert hop(307, "x") == ("POST", "http://app:8080/a/x", True)
    assert hop(303, "http://app:8081/") == ("GET", "http://app:8081/", False)
    assert hop(302, "//other/x", "HEAD") == ("HEAD", "http://other/x", False)
    assert hop(302, "http://[::1/x") == ("GET", "http://[::1/x", False)
    assert hop(200, "/x") is None


def test_large_and_slow_replies_are_cut_off() -> None:
    with site() as target:
        target.pages["/big"] = (200, {}, b"x" * 5000)
        reply = _send(target, "/big", limits=Limits(response_bytes=100))
        assert reply.truncated and len(reply.body) == 100
        target.delay = 0.5
        slow = _send(target, "/", limits=Limits(timeout_seconds=0.1))
    assert slow.status is None and "didn't answer" in slow.note


def test_a_target_that_is_down_is_a_result() -> None:
    with site() as target:
        pass
    assert _send(target, "/").status is None
