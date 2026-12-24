"""The `provenscan code` commands."""

import argparse
import os
from pathlib import Path
from typing import Any

from provenscan.code_inspection import tool
from provenscan.code_inspection.scanner import program
from provenscan.code_inspection.secrets import Gitleaks, our_search
from provenscan.code_inspection.service import CodeInspector, CodeRecord
from provenscan.code_inspection.snapshot import InspectionError
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.findings.cli import desk
from provenscan.runners import ready


def add(modules: Any) -> None:  # noqa: ANN401
    code = modules.add_parser("code", help="look for causes in the code (Option 2)")
    actions = code.add_subparsers(dest="action", required=True)
    actions.add_parser("install-scanner", help="download the search for secrets, once")
    actions.add_parser("ready", help="say what an inspection still needs")
    look = actions.add_parser("inspect", help="copy the approved code, scan it, delete it")
    look.add_argument("consent")
    look.add_argument("run", help="the ID of the gateway run that the live tests use")
    show = actions.add_parser("show", help="show what was found in the code for a run")
    show.add_argument("run")
    compare = actions.add_parser("compare", help="link leads to the findings that were proven")
    compare.add_argument("run")
    history = actions.add_parser("history", help="list what was done with the code for a run")
    history.add_argument("run")
    actions.add_parser("cleanup", help="delete copies that a program left behind")


def scanner_path() -> Path:
    return Path(os.environ.get("PROVENSCAN_GITLEAKS", ready.data() / "tools/gitleaks"))


def inspector() -> CodeInspector:
    data = ready.data()
    data.mkdir(parents=True, exist_ok=True)
    consent = Path(os.environ.get("PROVENSCAN_CONSENT_DB", "data/consent.db"))
    return CodeInspector(
        ConsentService(Store(consent)), Store(data / "code.db", about="code"), data / "code",
        (Gitleaks(scanner_path()), our_search),
    )  # fmt: skip


def missing() -> list[str]:
    found: list[str] = []
    try:
        Gitleaks(scanner_path()).check()
    except InspectionError as error:
        found.append(str(error))
    if not program().is_file():
        found.append("the code scanner isn't installed (uv sync --group code)")
    return found


def _record(run_id: str) -> CodeRecord:
    if not (record := inspector().record(run_id)):
        raise InspectionError(f"no code was inspected for {run_id}")
    return record


def _show(record: CodeRecord) -> None:
    """Names come from the project, so control characters are shown as text."""
    kept = f"deleted {record.deleted_at:%Y-%m-%d %H:%M} UTC" if record.deleted_at else "STILL THERE"
    print(f"{record.project!r}, commit {record.commit[:12]}, {record.files} files read, "
          f"copy {kept}")  # fmt: skip
    for why, count in record.left_out.items():
        print(f"  not copied, {why}: {count}")
    if record.secrets:
        print(f"  {len(record.secrets)} secrets are written in the code. Please replace them:")
    for one in record.secrets:
        print(f"    {one.file!r} line {one.line}: {one.kind}")
    for one in record.not_inspected:
        print(f"  not inspected: {one!r}")
    for lead in record.leads:
        print(f"  {lead.id} {lead.status.replace('_', ' ')}, {lead.entry_id} at {lead.file!r} "
              f"line {lead.line} (found by {lead.source}): {lead.reason!r}")  # fmt: skip
        print(f"    {lead.suggested_test!r}")


def run(args: argparse.Namespace) -> int:
    match args.action:
        case "install-scanner":
            tool.install(scanner_path())
            print(f"installed in {scanner_path()}")
        case "ready":
            wanting = missing()
            print("\n".join(f"missing: {one}" for one in wanting) or "ready")
            return 1 if wanting else 0
        case "inspect":
            with inspector().start(args.consent, args.run):
                pass
            _show(_record(args.run))
        case "show":
            _show(_record(args.run))
        case "compare":
            _show(inspector().settle(args.run, desk()))
        case "history":
            entries = inspector().history(args.run)
            if not entries:
                raise InspectionError(f"no code was inspected for {args.run}")
            for entry in entries:
                print(f"{entry.at}  {entry.action}: {entry.reason!r}")
        case _:
            print(f"copies deleted: {inspector().clean_up()}")
    return 0
