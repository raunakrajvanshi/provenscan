"""The tester's only way out: an encrypted tunnel to the AI provider, and to nothing else.

It never sees inside the tunnel. It only decides which host and port one may be opened to.
"""

import asyncio
import ipaddress
import logging
import re
import socket
from collections.abc import Awaitable, Callable

_CONNECT = re.compile(rb"CONNECT ([A-Za-z0-9.-]{1,253}):443 HTTP/1\.[01]\r\n")
_MAX_HEAD = 8192
_log = logging.getLogger(__name__)

Resolver = Callable[[str], Awaitable[list[str]]]


async def public_addresses(host: str) -> list[str]:
    """Look a host up. A private answer is refused, so DNS can't point the tunnel inwards."""
    found = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = [str(entry[4][0]) for entry in found]
    if not addresses or not all(ipaddress.ip_address(a).is_global for a in addresses):
        raise OSError(f"{host} doesn't have a public address")
    return addresses


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


class Egress:
    def __init__(
        self, allowed: frozenset[str], resolve: Resolver = public_addresses, port: int = 443
    ) -> None:
        self._allowed, self._resolve, self._port = allowed, resolve, port

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(10):
                head = await reader.readuntil(b"\r\n\r\n")
            wanted = _CONNECT.match(head)
            host = wanted[1].decode().lower() if wanted else ""
            if len(head) > _MAX_HEAD or host not in self._allowed:
                _log.warning("refused a connection that isn't to the AI provider")
                await self._reply(writer, b"403 Forbidden")
                return
            async with asyncio.timeout(10):
                address = (await self._resolve(host))[0]
                far_reader, far_writer = await asyncio.open_connection(address, self._port)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            await self._reply(writer, b"502 Bad Gateway")
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await asyncio.gather(_copy(reader, far_writer), _copy(far_reader, writer))

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, status: bytes) -> None:
        try:
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()


async def serve(allowed: frozenset[str], host: str, port: int) -> None:
    server = await asyncio.start_server(Egress(allowed).handle, host, port, limit=_MAX_HEAD)
    async with server:
        await server.serve_forever()
