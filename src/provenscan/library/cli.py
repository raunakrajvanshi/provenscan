"""The `provenscan library` commands."""

import argparse
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from provenscan.checks.sqli.templates import SET_ID, read_templates
from provenscan.gateway.tokens import WEAK_ID, read_weak_secrets
from provenscan.library.catalogue import (
    APPROVALS,
    ENTRY_IDS,
    TEMPLATES,
    approve,
    open_catalogue,
    read_approvals,
    read_entries,
    source_ids,
    why_not,
)
from provenscan.reports.plain import PLAIN_ID, read_plain
from provenscan.scoring.rules import RULES_ID, read_rules


def add(modules: Any) -> None:  # noqa: ANN401
    library = modules.add_parser("library", help="look up tests and search the guidance")
    library.add_argument(
        "--data",
        type=Path,
        default=Path(os.environ.get("PROVENSCAN_LIBRARY", "library_data")),
        help="the folder with the tests and guides (default: %(default)s)",
    )
    library.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("PROVENSCAN_LIBRARY_DB", "data/library.db")),
        help="where passages are kept (default: %(default)s)",
    )
    actions = library.add_subparsers(dest="action", required=True)
    actions.add_parser("check", help="list the tests that can't be used, and why")
    actions.add_parser("show", help="show a test, approved or not").add_argument("id")
    approving = actions.add_parser("approve", help="approve tests after reading them")
    approving.add_argument("ids", nargs="+", metavar="ID")
    approving.add_argument("--by", required=True, help="the security reviewer's full name")
    actions.add_parser("fetch-model", help="download the search model, which then runs here")
    actions.add_parser("build", help="read the approved tests and the guides into the library")
    adding = actions.add_parser("add", help="add a project's document")
    adding.add_argument("--project", required=True)
    adding.add_argument("--file", type=Path, required=True)
    adding.add_argument("--name", help="replaces the document with this name (default: file name)")
    forgetting = actions.add_parser("forget", help="delete everything kept for a project")
    forgetting.add_argument("--project", required=True)
    searching = actions.add_parser("search", help="find guidance for a project")
    searching.add_argument("query")
    searching.add_argument("--project", required=True)
    kinds = ("catalogue", "guide", "project", "finding")
    searching.add_argument("--kind", action="append", choices=kinds, help="default: every kind")
    measuring = actions.add_parser("measure", help="measure search with the labelled questions")
    measuring.add_argument("--report", type=Path, help="write the full result to this file")


def _check(args: argparse.Namespace) -> int:
    catalogue = open_catalogue(args.data)
    for gap in catalogue.gaps:
        print(f"{gap.id}: {gap.reason}")
    for name, reason in catalogue.list_gaps.items():
        print(f"{name}: {reason}")
    print(f"{len(catalogue.entries)} tests ready, {len(catalogue.gaps)} not ready")
    return 1 if catalogue.gaps or catalogue.list_gaps else 0


def _show(args: argparse.Namespace) -> int:
    if args.id in (RULES_ID, PLAIN_ID):
        texts = read_rules() if args.id == RULES_ID else read_plain()
        reason = why_not(texts, read_approvals(args.data / APPROVALS))
        print(f"{texts.as_text()}\n\nStatus: {reason or 'approved'}")
        return 1 if reason else 0
    catalogue = open_catalogue(args.data)
    if args.id in (SET_ID, WEAK_ID):
        made = read_templates(args.data / TEMPLATES) if args.id == SET_ID else read_weak_secrets()
        print(made.as_text())
        print(f"\nStatus: {catalogue.list_gaps.get(args.id, 'approved')}")
        return 1 if args.id in catalogue.list_gaps else 0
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
    path = args.data / APPROVALS
    lists = [read_templates(args.data / TEMPLATES), read_weak_secrets()]
    everything = [*entries, *lists, read_rules(), read_plain()]
    for approval in approve(path, everything, set(args.ids), args.by, datetime.now(UTC)):
        print(f"{approval.id} version {approval.version} is approved by {approval.by}")
    return 0


def _fetch_model(args: argparse.Namespace) -> int:
    from provenscan.library.embedding import fetch_model

    print(f"ready: {fetch_model()}")
    return 0


# Search needs large packages that the gateway doesn't have, so they are loaded only here.


def _build(args: argparse.Namespace) -> int:
    from provenscan.library.passages import entry_document, read_guides
    from provenscan.library.search import open_store

    entries = open_catalogue(args.data).entries
    documents = [*map(entry_document, entries), *read_guides(args.data)]
    open_store(args.db).replace_shared(documents)
    passages = sum(len(document.sections) for document in documents)
    print(f"{len(entries)} approved tests and {len(documents) - len(entries)} guides are ready")
    print(f"{passages} passages")
    return 0


def _add(args: argparse.Namespace) -> int:
    from provenscan.library.passages import read_project_document
    from provenscan.library.search import open_store

    document = read_project_document(args.file, args.project, args.name)
    open_store(args.db).add([document])
    print(f"{document.id} is ready for {document.project_id}: {len(document.sections)} passages")
    return 0


def _forget(args: argparse.Namespace) -> int:
    from provenscan.library.search import open_store

    removed = open_store(args.db).forget(args.project)
    print(f"documents deleted for {args.project}: {removed}")
    return 0


def _search(args: argparse.Namespace) -> int:
    from provenscan.library.search import ALL_KINDS, open_library

    library = open_library(args.data, args.db)
    found = library.search(args.query, project_id=args.project, kinds=args.kind or ALL_KINDS)
    for n, passage in enumerate(found, 1):
        print(f"{n}. {passage.document} | {passage.section} | version {passage.version}")
        print(f"   {' '.join(passage.text.split())[:150]}")
    if not found:
        print("nothing relevant was found")
    return 0 if found else 1


def _measure(args: argparse.Namespace) -> int:
    from provenscan.library import measure
    from provenscan.library.embedding import LocalEmbedder

    embedder = LocalEmbedder()
    results = measure.run_questions(args.data, embedder)
    good = True
    for group in measure.groups(results):
        hits, answered, empty, none = measure.counts(group.test, group.least)
        good = good and hits / answered >= measure.TARGET
        print(f"{group.name}: threshold {group.least}, best {measure.best_threshold(group.tuning)}")
        print(f"  test questions: right passage in the top 5 for {hits} of {answered}")
        print(f"  test questions: no result for {empty} of {none} questions without an answer")
    if args.report:
        args.report.write_text(measure.report(results, embedder))
    return 0 if good else 1


def run(args: argparse.Namespace) -> int:
    commands = {
        "check": _check,
        "show": _show,
        "approve": _approve,
        "fetch-model": _fetch_model,
        "build": _build,
        "add": _add,
        "forget": _forget,
        "search": _search,
        "measure": _measure,
    }
    return commands[args.action](args)
