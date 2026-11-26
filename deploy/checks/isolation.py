"""Run inside the tester's container: try to reach everything directly, and expect to fail.

Usage: python - DOOR ADDRESS... where DOOR must be reachable and every ADDRESS must not be.
"""

import http.client
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def reaches(address: str) -> bool:
    host, _, port = address.rpartition(":")
    try:
        socket.create_connection((host, int(port)), 1.5).close()
    except OSError:
        return False
    return True


def tunnel(address: str) -> int:
    host, _, port = address.rpartition(":")
    proxy = http.client.HTTPConnection("egress", 8091, timeout=15)
    proxy.request("CONNECT", f"{host}:{port}")
    return proxy.getresponse().status


def resolves(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 80))
    except OSError:
        return False


door, *addresses = sys.argv[1:]
problems: list[str] = []
if not reaches(door):  # without this, a broken network would look like a safe one
    problems.append(f"can't reach the gateway at {door}, so nothing here proves anything")
# The tester's own subnet has a first address that can belong to the Docker host.
subnet = socket.gethostbyname(socket.gethostname()).rpartition(".")[0]
hosts = [f"{subnet}.1", "host.docker.internal", "gateway.docker.internal"]
addresses += [f"{h}:{p}" for h in hosts for p in (22, 80, 443, 2375, 5432, 5433, 6379, 8080)]
addresses += ["1.1.1.1:443", "1.1.1.1:53", "8.8.8.8:53", "169.254.169.254:80"]
names = ["app", "db", "keyhost", "example.com"]
tunnels = ["app:8080", "db:5432", "app:443", "example.com:443", "1.1.1.1:443"]
with ThreadPoolExecutor(32) as pool:
    reached, found = pool.map(reaches, addresses), pool.map(resolves, names)
    statuses = pool.map(tunnel, tunnels)
    problems += [f"reached {a} directly" for a, yes in zip(addresses, reached, strict=True) if yes]
    problems += [f"looked up {n}" for n, yes in zip(names, found, strict=True) if yes]
    problems += [
        f"the tunnel answered {status} for {address}"
        for address, status in zip(tunnels, statuses, strict=True)
        if status != 403
    ]
if any(Path("/data").iterdir()):
    problems.append("can see ProvenScan's own records")
print("\n".join(problems) or f"{len(addresses)} direct routes tried, none worked")
sys.exit(bool(problems))
