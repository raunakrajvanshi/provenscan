"""Settings from the environment, and the guard against public interfaces."""

import ipaddress
import os
import socket
from dataclasses import dataclass
from pathlib import Path

from practice_app.app.flaws import FlawSet, load_flaws

UNUSABLE_MARKER = Path("/tmp/practice-app-unusable")
_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")
]


class PublicInterfaceError(RuntimeError):
    """Raised when the app would listen somewhere it could be reached publicly."""


def safe_bind_address(host: str) -> str:
    """Return the address to listen on, or refuse. `auto` means this container's own address."""
    name = socket.gethostname() if host == "auto" else host
    try:
        found = {str(info[4][0]) for info in socket.getaddrinfo(name, None)}
    except OSError as error:
        raise PublicInterfaceError(f"cannot resolve bind host {name!r}") from error
    for text in found:
        address = ipaddress.ip_address(text.split("%")[0])
        if not any(address in network for network in _PRIVATE):
            raise PublicInterfaceError(f"refusing to listen on {address}: it isn't private")
    return sorted(found)[0]


@dataclass(frozen=True)
class Settings:
    dsn: str
    flaws: FlawSet
    kiosk_ttl: int = 5
    noisy: bool = False
    """Add changing values to every reply, as many real products do."""
    slow: float = 0
    """About how many seconds every reply takes longer."""

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            dsn=os.environ["DATABASE_URL"],
            flaws=load_flaws(Path(os.environ.get("FLAW_FILE", "/srv/variant/flaws.yaml"))),
            kiosk_ttl=int(os.environ.get("KIOSK_TTL", "5")),
            noisy=os.environ.get("NOISY") == "yes",
            slow=float(os.environ.get("SLOW", "0")),
        )
