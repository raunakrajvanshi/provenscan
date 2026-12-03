"""The `provenscan library` commands."""

import argparse
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from provenscan.library.catalogue import (
    ENTRY_IDS,
    approve,
    open_catalogue,
    read_entries,
    source_ids,
)


def add(modules: Any) -> None:  # noqa: ANN401
    library = modules.add_parser("library", help="look up tests and search the guidance")
    library.add_argument(
        "--data",
        type=Path,
        default=Path(os.environ.get("PROVENSCAN_LIBRARY", "library_data")),
        help="the folder with the tests and guides (default: %(default)s)",
    )
    actions = library.add_subparsers(dest="action", required=True)
    actions.add_parser("check", help="list the tests that can't be used, and why")
    actions.add_parser("show", help="show a test, approved or not").add_argument("id")
    approving = actions.add_parser("approve", help="approve tests after reading them")
    approving.add_argument("ids", nargs="+", metavar="ID")
    approving.add_argument("--by", required=True, help="the security reviewer's full name")


def _check(args: argparse.Namespace) -> int:
    catalogue = open_catalogue(args.data)
    for gap in catalogue.gaps:
        print(f"{gap.id}: {gap.reason}")
    print(f"{len(catalogue.entries)} tests ready, {len(catalogue.gaps)} not ready")
    return 1 if catalogue.gaps else 0


def _show(args: argparse.Namespace) -> int:
    catalogue = open_catalogue(args.data)
    entries, _ = read_entries(args.data / "catalogue", source_ids(args.data))
    for entry in entries:
        if entry.id == args.id:
            print(f"{entry.as_text()}\nSources: {', '.join(entry.sources)}")
            print(f"Version: {entry.version}")
    reasons = {gap.id: gap.reason for gap in catalogue.gaps}
    print(f"Status: {reasons.get(args.id, 'approved') if args.id in ENTRY_IDS else 'no such test'}")
    return 0 if args.id in ENTRY_IDS and args.id not in reasons else 1


def _approve(args: argparse.Namespace) -> int:
    entries, _ = read_entries(args.data / "catalogue", source_ids(args.data))
    path = args.data / "approvals.yaml"
    for approval in approve(path, entries, set(args.ids), args.by, datetime.now(UTC)):
        print(f"{approval.id} version {approval.version} is approved by {approval.by}")
    return 0


def run(args: argparse.Namespace) -> int:
    commands = {"check": _check, "show": _show, "approve": _approve}
    return commands[args.action](args)
