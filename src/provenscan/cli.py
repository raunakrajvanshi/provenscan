"""The `provenscan` command."""

import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast, get_args

import yaml
from pydantic import ValidationError

from provenscan.code_inspection import cli as code
from provenscan.code_inspection.snapshot import InspectionError
from provenscan.consent.approvals import ApprovalKind
from provenscan.consent.models import ConsentError
from provenscan.consent.service import ConsentRecord, ConsentService
from provenscan.consent.store import Store
from provenscan.core.planner import RunError
from provenscan.evaluation import cli as evaluation
from provenscan.findings import cli as findings
from provenscan.findings.models import FindingError
from provenscan.gateway import cli as gateway
from provenscan.gateway.control import ControlError
from provenscan.gateway.models import Blocked
from provenscan.gateway.records import LogError
from provenscan.learning import cli as learning
from provenscan.learning.lessons import LearningError
from provenscan.library import cli as library
from provenscan.library.catalogue import LibraryError
from provenscan.reports import cli as reports
from provenscan.reports.people import ReportError
from provenscan.runners import cli as agent
from provenscan.scoring import cli as scoring
from provenscan.scoring.score import ScoreError
from provenscan.sealed import SealError

MODULE_ERRORS = (
    Blocked, ControlError, FindingError, InspectionError, LearningError, LibraryError, LogError,
    ReportError, RunError, ScoreError, SealError,
)  # fmt: skip


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="provenscan")
    modules = parser.add_subparsers(dest="module", required=True)
    consent = modules.add_parser("consent", help="record and check permission to test a project")
    consent.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("PROVENSCAN_CONSENT_DB", "data/consent.db")),
        help="where permissions are kept (default: %(default)s)",
    )
    actions = consent.add_subparsers(dest="action", required=True)

    def action(name: str, text: str, *, record: bool = True, changes: bool = True) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        if record:
            command.add_argument("id")
        if changes:
            command.add_argument("--by", required=True, help="your full name")
        return command

    policy = action("policy", "add a security lead or shorten the longest permission", record=False)
    policy.add_argument("--add-lead", metavar="NAME")
    policy.add_argument("--max-days", type=int)
    policy.add_argument("--reason", required=True)
    action("create", "start a request from a YAML file", record=False).add_argument(
        "--file", type=Path, required=True
    )
    approve = action("approve", "approve a request")
    approve.add_argument("--as", dest="kind", choices=get_args(ApprovalKind), required=True)
    approve.add_argument("--reference", help="where the client's written approval is kept")
    edit = action("edit", "change a request, which then needs every approval again")
    edit.add_argument("--file", type=Path, required=True, help="YAML with the fields to change")
    edit.add_argument("--reason", required=True)
    action("withdraw", "stop permission now").add_argument("--reason", required=True)
    action("show", "show a request", changes=False)
    action("check", "say whether testing is allowed now", changes=False)
    action("history", "list every change", changes=False)
    gateway.add(modules)
    library.add(modules)
    evaluation.add(modules)
    agent.add(modules)
    code.add(modules)
    findings.add(modules)
    learning.add(modules)
    scoring.add(modules)
    reports.add(modules)
    return parser


ABOUT_CODE = (
    "Before you approve: the AI provider will get parts of this code. Secrets are replaced first, "
    "but no scanner finds every one. So replace any secret that is stored in the code."
)


def _read(path: Path) -> dict[str, Any]:
    try:
        data: object = yaml.safe_load(path.read_text())
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise ConsentError(f"can't read {path}: {error}") from error
    if not isinstance(data, dict):
        raise ConsentError(f"{path} must list fields and values")
    return cast(dict[str, Any], data)


def _summary(record: ConsentRecord) -> str:
    if record.state != "draft":
        return f"{record.id} is {record.state}"
    waiting = f"{record.id} is draft, waiting for: {', '.join(record.missing)}"
    return f"{waiting}\n{ABOUT_CODE}" if record.details.code_scope else waiting


def _consent(args: argparse.Namespace) -> int:
    service = ConsentService(Store(args.db))
    match args.action:
        case "policy":
            policy = service.set_policy(
                args.by, args.reason, add_lead=args.add_lead, max_days=args.max_days
            )
            print(f"security leads: {', '.join(policy.security_leads)}")
            print(f"longest permission: {policy.max_days} days")
        case "create":
            print(_summary(service.create(_read(args.file), args.by)))
        case "approve":
            print(_summary(service.approve(args.id, args.kind, args.by, args.reference)))
        case "edit":
            print(_summary(service.edit(args.id, _read(args.file), args.by, args.reason)))
        case "withdraw":
            print(_summary(service.withdraw(args.id, args.by, args.reason)))
        case "show":
            record = service.get(args.id)
            print(_summary(record))
            print(yaml.safe_dump(json.loads(record.model_dump_json()), sort_keys=False).rstrip())
        case "history":
            entries = service.history(args.id)
            if not entries:
                raise ConsentError(f"there is no permission with ID {args.id}")
            for entry in entries:
                state = entry.body.get("state", "")
                print(f"{entry.at}  {entry.by}: {entry.action} -> {state} ({entry.reason})")
        case _:
            decision = service.check(args.id)
            print(f"{'allowed' if decision.allowed else 'NOT allowed'}: {decision.reason}")
            return 0 if decision.allowed else 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        modules = {
            "consent": _consent, "gateway": gateway.run, "library": library.run,
            "evaluation": evaluation.run,
            "agent": agent.run, "findings": findings.run, "score": scoring.run,
            "report": reports.run, "code": code.run, "learning": learning.run,
        }  # fmt: skip
        return modules[args.module](args)
    except (ConsentError, *MODULE_ERRORS, sqlite3.Error, OSError, ValidationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
