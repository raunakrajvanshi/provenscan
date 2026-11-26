"""Where does a host name really lead? Fixed when a person starts a run, and checked every time."""

import ipaddress
import socket
from collections.abc import Callable, Collection

from provenscan.gateway.models import Blocked

Resolver = Callable[[str, int], list[str]]


def look_up(host: str, port: int) -> list[str]:
    found = socket.getaddrinfo(host.strip("[]"), port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(entry[4][0]) for entry in found))


def _is_dangerous(text: str, *, allow_loopback: bool) -> bool:
    """The gateway itself, cloud metadata services and other special addresses."""
    address = ipaddress.ip_address(text)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback:
        return not allow_loopback
    metadata = address == ipaddress.ip_address("fd00:ec2::254")
    return metadata or address.is_link_local or address.is_multicast or address.is_unspecified


def pin(
    host: str, port: int, resolve: Resolver = look_up, *, allow_loopback: bool = False
) -> list[str]:
    """Find the addresses a name leads to now, so a person can approve them with the run."""
    try:
        addresses = resolve(host, port)
        bad = [a for a in addresses if _is_dangerous(a, allow_loopback=allow_loopback)]
    except (OSError, ValueError) as error:
        raise Blocked("address", f"{host} can't be looked up") from error
    if not addresses or bad:
        raise Blocked("address", f"{host} doesn't lead to an address that may be tested")
    return addresses


def approved_address(
    host: str, port: int, pinned: Collection[str], resolve: Resolver = look_up,
    *, allow_loopback: bool = False,
) -> str:  # fmt: skip
    """Return the one address to connect to. The caller must use it and not look up again."""
    now = pin(host, port, resolve, allow_loopback=allow_loopback)
    if not set(now) <= set(pinned):
        raise Blocked("address", f"{host} now leads to an address that wasn't approved")
    return now[0]
