"""Send one approved request to one approved address, and follow nothing."""

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from provenscan.gateway.models import Limits
from provenscan.gateway.scope import Address


@dataclass(frozen=True)
class Reply:
    """`status` is None when the target didn't answer properly, and `note` says why."""

    status: int | None
    seconds: float
    headers: Mapping[str, str] = field(default_factory=dict[str, str])
    body: bytes = b""
    truncated: bool = False
    note: str = ""


Sender = Callable[[Address, str, str, Mapping[str, str], bytes | None, Limits], Reply]


def send(
    address: Address, ip: str, method: str, headers: Mapping[str, str], body: bytes | None,
    limits: Limits,
) -> Reply:  # fmt: skip
    default = {"http": 80, "https": 443}[address.scheme]
    host = address.host if address.port == default else f"{address.host}:{address.port}"
    start = time.monotonic()
    wait = limits.timeout_seconds
    request = httpx.Request(
        method,
        httpx.URL(scheme=address.scheme, host=ip, port=address.port),
        headers={"User-Agent": "ProvenScan", **headers, "Host": host,
                 "Accept-Encoding": "identity"},
        content=body,
        extensions={
            "target": address.sent.encode(), "sni_hostname": address.host,
            "timeout": {"connect": wait, "read": wait, "write": wait, "pool": wait},
        },
    )  # fmt: skip
    try:
        # The plain transport has no redirect, cookie or proxy handling that a target could abuse.
        with httpx.HTTPTransport(verify=address.scheme == "https", trust_env=False) as transport:
            response = transport.handle_request(request)
            assert isinstance(response.stream, httpx.SyncByteStream)
            data, truncated = b"", False
            for chunk in response.stream:
                data += chunk
                if len(data) > limits.response_bytes:
                    data, truncated = data[: limits.response_bytes], True
                    break
                if time.monotonic() - start > wait:
                    truncated = True
                    break
            response.close()
            seconds = time.monotonic() - start
            return Reply(response.status_code, seconds, dict(response.headers), data, truncated)
    except httpx.TimeoutException:
        note = f"the target didn't answer within {limits.timeout_seconds:g} seconds"
    except httpx.HTTPError as error:
        note = f"the target couldn't be reached or sent a broken reply ({type(error).__name__})"
    return Reply(None, time.monotonic() - start, note=note)


@dataclass(frozen=True)
class NextHop:
    method: str
    url: str
    same_origin: bool


def redirect(address: Address, method: str, reply: Reply) -> NextHop | None:
    """Turn a redirect into a new request, which must then pass every rule again."""
    location = reply.headers.get("location")
    if reply.status not in (301, 302, 303, 307, 308) or location is None:
        return None
    try:
        url = urljoin(f"{address.origin}{address.sent}", location)
    except ValueError:
        url = location  # too odd to read, so the scope rule will refuse it
    if reply.status in (301, 302, 303) and method not in ("GET", "HEAD"):
        method = "GET"
    # An odd address may fool this comparison, but it's then refused by the scope rule.
    return NextHop(method, url, url.lower().startswith(address.origin.lower() + "/"))
