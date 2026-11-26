"""The `provenscan gateway` commands."""

import argparse
import asyncio
import os
from typing import Any

from provenscan.gateway.egress import serve as serve_egress
from provenscan.gateway.server import deny_all, serve


def add(modules: Any) -> None:  # noqa: ANN401
    gateway = modules.add_parser("gateway", help="run and control the safety gateway")
    actions = gateway.add_subparsers(dest="action", required=True)
    server = actions.add_parser("serve", help="run the gateway")
    server.add_argument("--listen", default="127.0.0.1", help="name or address of the tester side")
    server.add_argument("--port", type=int, default=8090)
    egress = actions.add_parser("egress", help="run the tunnel to the AI provider")
    egress.add_argument("--listen", default="127.0.0.1")
    egress.add_argument("--port", type=int, default=8091)


def run(args: argparse.Namespace) -> int:
    if args.action == "egress":
        hosts = os.environ.get("PROVENSCAN_MODEL_HOSTS", "api.anthropic.com")
        allowed = frozenset(host.strip().lower() for host in hosts.split(",") if host.strip())
        asyncio.run(serve_egress(allowed, args.listen, args.port))
    else:
        serve(deny_all, args.listen, args.port)
    return 0
