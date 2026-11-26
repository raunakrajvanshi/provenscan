import asyncio
from collections.abc import Awaitable, Callable

import pytest

from provenscan.gateway.egress import Egress, public_addresses

ALLOWED = frozenset({"api.example.test"})


async def _here(_: str) -> list[str]:
    return ["127.0.0.1"]


async def _no_answer(_: str) -> list[str]:
    raise OSError("no such host")


def ask(first_line: str, resolve: Callable[[str], Awaitable[list[str]]] = _here) -> bytes:
    """Send one request to the tunnel, with an echo service standing in for the AI provider."""

    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"echo:" + await reader.read(100))
        await writer.drain()
        writer.close()

    async def main() -> bytes:
        provider = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = provider.sockets[0].getsockname()[1]
        tunnel = Egress(ALLOWED, resolve, port)
        door = await asyncio.start_server(tunnel.handle, "127.0.0.1", 0, limit=8192)
        async with provider, door:
            reader, writer = await asyncio.open_connection(*door.sockets[0].getsockname())
            writer.write(f"{first_line}\r\nHost: x\r\n\r\n".encode())
            reply = await reader.readuntil(b"\r\n\r\n")
            if b" 200 " in reply:
                writer.write(b"hello")
                reply += await reader.read()
            writer.close()
            return reply

    return asyncio.run(asyncio.wait_for(main(), 5))


@pytest.mark.parametrize("host", ["api.example.test", "API.Example.Test"])
def test_the_provider_can_be_reached(host: str) -> None:
    assert ask(f"CONNECT {host}:443 HTTP/1.1").endswith(b"echo:hello")


@pytest.mark.parametrize(
    "line",
    [
        "CONNECT app:8080 HTTP/1.1",
        "CONNECT app:443 HTTP/1.1",
        "CONNECT api.example.test:8443 HTTP/1.1",
        "CONNECT api.example.test.evil.test:443 HTTP/1.1",
        "CONNECT evil.test:443@api.example.test:443 HTTP/1.1",
        "CONNECT 10.0.0.1:443 HTTP/1.1",
        "GET http://api.example.test/ HTTP/1.1",
        "GET / HTTP/1.1",
    ],
)
def test_everything_else_is_refused(line: str) -> None:
    assert ask(line).startswith(b"HTTP/1.1 403")


def test_a_failed_lookup_opens_nothing() -> None:
    assert ask("CONNECT api.example.test:443 HTTP/1.1", _no_answer).startswith(b"HTTP/1.1 502")


def test_dns_cannot_point_the_tunnel_at_a_private_address() -> None:
    with pytest.raises(OSError, match="public address"):
        asyncio.run(public_addresses("127.0.0.1"))
