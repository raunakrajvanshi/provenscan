"""The `provenscan report` commands."""

import argparse
import os
from collections.abc import Callable
from dataclasses import dataclass
from getpass import getpass
from pathlib import Path
from typing import Any

from provenscan.code_inspection.cli import inspector
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.findings.cli import desk
from provenscan.gateway.records import Records
from provenscan.learning.cli import classroom
from provenscan.library.catalogue import APPROVALS, open_catalogue, read_approvals, why_not
from provenscan.reports.cleanup import Agreed, Cleanup
from provenscan.reports.people import People, ReportError
from provenscan.reports.plain import read_plain
from provenscan.runners import ready
from provenscan.scoring.cli import office


def add(modules: Any) -> None:  # noqa: ANN401
    reports = modules.add_parser("report", help="show reports, and manage who may see them")
    actions = reports.add_subparsers(dest="action", required=True)

    def action(name: str, text: str) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        command.add_argument("--by", required=True, help="your full name")
        return command

    serve = actions.add_parser("serve", help="open the site, on this computer only")
    serve.add_argument("--port", type=int, default=8095)
    account = action("account", "create a local account, or give it a new password")
    account.add_argument("name")
    account.add_argument("--leader", action="store_true", help="sees the totals of every project")
    action("remove-account", "close an account").add_argument("name")
    for name, text in {
        "allow": "let a developer see a project's details", "disallow": "take that back",
    }.items():  # fmt: skip
        command = action(name, text)
        command.add_argument("project")
        command.add_argument("name")
    actions.add_parser("views", help="list who opened or downloaded what")
    actions.add_parser("cleanup", help="delete details whose agreed time is over")


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


@dataclass(frozen=True)
class Rooms:
    """Every part that the commands and the site need."""

    people: People
    consent: ConsentService
    agreed: Agreed
    cleanup: Cleanup
    ledger: Callable[[], Ledger]


def rooms() -> Rooms:
    consent = ConsentService(Store(_path("PROVENSCAN_CONSENT_DB", "data/consent.db")))
    gateway = Records(_path("PROVENSCAN_GATEWAY_DB", "data/gateway.db"))
    data = ready.data()
    data.mkdir(parents=True, exist_ok=True)

    def ledger() -> Ledger:
        return Ledger(data / "runs.db")

    agreed = Agreed(consent, gateway)
    cleanup = Cleanup(
        agreed, gateway, desk(), office(), ledger, data / "traces", inspector(), classroom()
    )
    people = People(Store(data / "reports.db", about="reports"), consent)
    return Rooms(people, consent, agreed, cleanup, ledger)


def _serve(port: int) -> None:
    # Only the site needs these. The gateway doesn't have them.
    import uvicorn

    from provenscan.reports.data import Reports, read_sources
    from provenscan.reports.site import make_site

    made, library, texts = rooms(), ready.library(), read_plain()
    reports = Reports(
        made.people, made.consent, made.agreed, office(), desk(), made.ledger,
        open_catalogue(library), texts, why_not(texts, read_approvals(library / APPROVALS)),
        read_sources(library), inspector().record,
    )  # fmt: skip
    print(f"open http://127.0.0.1:{port}, and stop with Ctrl+C")
    uvicorn.run(make_site(reports, made.people, made.cleanup), host="127.0.0.1", port=port,
                log_level="warning", server_header=False)  # fmt: skip


def run(args: argparse.Namespace) -> int:
    if args.action == "serve":
        _serve(args.port)
        return 0
    made = rooms()
    match args.action:
        case "account":
            password = getpass("New password: ")
            if getpass("Again: ") != password:
                raise ReportError("the two passwords aren't the same")
            made.people.set_account(args.name, password, args.by, leader=args.leader)
            print(f"{args.name!r} can sign in")
        case "remove-account":
            made.people.remove_account(args.name, args.by)
            print(f"{args.name!r} can't sign in any more")
        case "allow" | "disallow":
            allowed = args.action == "allow"
            made.people.set_developer(args.project, args.name, args.by, allowed=allowed)
            names = ", ".join(map(repr, made.people.developers(args.project)))
            print(f"developers of {args.project!r}: {names or 'nobody'}")
        case "views":
            for entry in made.people.views():
                print(f"{entry.at}  {entry.by!r}: {entry.action} {entry.body['project']!r}")
        case _:
            print("\n".join(made.cleanup.run()) or "nothing had to be deleted")
    return 0
