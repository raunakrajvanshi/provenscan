"""The `provenscan gateway` commands."""

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any

from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.gateway.accounts import load_accounts
from provenscan.gateway.control import Control
from provenscan.gateway.egress import serve as serve_egress
from provenscan.gateway.engine import Gateway
from provenscan.gateway.models import Limits
from provenscan.gateway.records import Records
from provenscan.gateway.server import serve


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def add(modules: Any) -> None:  # noqa: ANN401
    gateway = modules.add_parser("gateway", help="run and control the safety gateway")
    gateway.add_argument(
        "--db", type=Path, default=_path("PROVENSCAN_GATEWAY_DB", "data/gateway.db"),
        help="where runs and the log are kept (default: %(default)s)",
    )  # fmt: skip
    gateway.add_argument(
        "--consent-db", type=Path, default=_path("PROVENSCAN_CONSENT_DB", "data/consent.db")
    )
    actions = gateway.add_subparsers(dest="action", required=True)

    def action(name: str, text: str, *, by: bool = True, reason: bool = True) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        if by:
            command.add_argument("--by", required=True, help="your full name")
            command.add_argument("--reason", required=reason, default="reviewed")
        return command

    server = action("serve", "run the gateway", by=False)
    server.add_argument("--listen", default="127.0.0.1", help="name or address of the tester side")
    server.add_argument("--port", type=int, default=8090)
    server.add_argument("--accounts", type=Path, help="YAML with the test accounts")
    egress = action("egress", "run the tunnel to the AI provider", by=False)
    egress.add_argument("--listen", default="127.0.0.1")
    egress.add_argument("--port", type=int, default=8091)

    start = action("start-run", "allow a tester to start", reason=False)
    start.add_argument("consent")
    for name, field in Limits.model_fields.items():
        kind = float if field.annotation is float else int
        start.add_argument(f"--{name.replace('_', '-')}", type=kind, default=field.default)
    action("runs", "list runs", by=False)
    action("holds", "list requests waiting for a person", by=False)
    action("approve", "let one held request through once", reason=False).add_argument("hold")
    action("reject", "refuse a held request", reason=False).add_argument("hold")
    stop = action("stop", "stop a run now, for good")
    which = stop.add_mutually_exclusive_group(required=True)
    which.add_argument("run", nargs="?")
    which.add_argument("--all", action="store_true")
    action("resume", "continue a paused run").add_argument("run")
    action("log", "print the log", by=False).add_argument("--run")
    action("verify", "check that the log and evidence are complete and unaltered", by=False)


def _plain(value: object) -> str:
    """Escape control characters: held requests were written by the AI, not by us."""
    return json.dumps(value)


def _print_log(records: Records, run: str | None) -> None:
    with records.open() as db:
        for entry in db.entries():
            if run is None or entry.get("run") == run:
                print(_plain(entry))


def _verify(records: Records) -> None:
    with records.open() as db:
        count, last = db.verify()
    print(f"the log is complete: {count} entries, last seal {last[:16]}")


def _serve(args: argparse.Namespace, records: Records, consent: ConsentService) -> None:
    logging.basicConfig(level=logging.WARNING)
    accounts = load_accounts(args.accounts) if args.accounts else None
    gateway = Gateway(records, consent, accounts)
    serve(lambda raw: gateway.handle(raw).model_dump(), args.listen, args.port)


def run(args: argparse.Namespace) -> int:
    if args.action == "egress":
        hosts = os.environ.get("PROVENSCAN_MODEL_HOSTS", "api.anthropic.com")
        allowed = frozenset(host.strip().lower() for host in hosts.split(",") if host.strip())
        asyncio.run(serve_egress(allowed, args.listen, args.port))
        return 0
    records = Records(args.db)
    consent = ConsentService(Store(args.consent_db))
    control = Control(records, consent)
    match args.action:
        case "serve":
            _serve(args, records, consent)
        case "start-run":
            limits = Limits.model_validate(
                {name: getattr(args, name) for name in Limits.model_fields}
            )
            started = control.start_run(args.consent, args.by, limits)
            print(f"{started.id} is running")
            print(f"approved addresses: {_plain(started.pins)}")
        case "runs":
            for item in control.runs():
                print(f"{item.id}  {item.state}  {item.consent_id}")
        case "holds":
            for hold in control.waiting():
                print(f"{hold.id}  {hold.run_id}  {_plain(hold.shown)}")
        case "approve" | "reject":
            hold = control.decide(
                args.hold, args.by, approve=args.action == "approve", reason=args.reason
            )
            print(f"{hold.id} is {hold.state}")
        case "stop":
            stopped = control.stop(args.by, args.reason, None if args.all else args.run)
            print(f"stopped: {', '.join(stopped) or 'nothing was running'}")
        case "resume":
            control.resume(args.run, args.by, args.reason)
            print(f"{args.run} is running")
        case "log":
            _print_log(records, args.run)
        case _:
            _verify(records)
    return 0
