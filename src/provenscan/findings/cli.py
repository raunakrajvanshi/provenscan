"""The `provenscan findings` commands."""

import argparse
import sqlite3
import sys
from typing import Any

from provenscan.consent.models import ConsentError
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.findings.models import SEVERITIES, Finding, FindingError
from provenscan.findings.service import FindingsService
from provenscan.runners import ready


def add(modules: Any) -> None:  # noqa: ANN401
    findings = modules.add_parser("findings", help="see and review what was found")
    actions = findings.add_subparsers(dest="action", required=True)

    def action(name: str, text: str, *, person: bool = False, reason: bool = True) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        command.add_argument("id")
        if person:
            command.add_argument("--by", required=True, help="your full name")
            command.add_argument("--reason", required=reason, default="")
        return command

    actions.add_parser("list", help="list a project's findings").add_argument("project")
    action("show", "show a finding with its evidence")
    action("history", "list every change to a finding")
    confirm = action("confirm", "say that a finding is right", person=True, reason=False)
    confirm.add_argument("--severity", choices=SEVERITIES, help="change it, with a reason")
    action("reject", "say that a finding is wrong", person=True)
    severity = action("severity", "change how serious a finding is", person=True)
    severity.add_argument("severity", choices=SEVERITIES)
    merge = action("merge", "two findings have one cause", person=True)
    merge.add_argument("other")
    split = action("split", "give some endpoints a finding of their own", person=True)
    split.add_argument("--endpoint", action="append", required=True, help="such as 'GET /notes'")
    waiting = actions.add_parser("waiting", help="say why the report is still a draft")
    waiting.add_argument("project")
    waiting.add_argument("run")


def desk() -> FindingsService:
    path = ready.data() / "findings.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return FindingsService(Store(path, about="findings"))


def _line(finding: Finding) -> str:
    risk = ", a design risk" if finding.design_risk and not finding.rated else ""
    places = ", ".join(finding.endpoints)
    return f"{finding.id}  {finding.entry_id} {finding.severity}{risk}, {finding.state}: {places!r}"


def _show(service: FindingsService, finding: Finding) -> None:
    """Replies and claims come from outside, so control characters are shown as text."""
    print(_line(finding))
    print(f"  cause: {'; '.join(finding.causes)!r}, usually {finding.starting_severity}")
    if finding.reviewer:
        print(f"  reviewed by {finding.reviewer!r}: {finding.review!r}")
    for proof in finding.proofs:
        print(f"  {proof.outcome} at {proof.endpoint!r} as {', '.join(proof.accounts)!r}: "
              f"{proof.claim!r}")  # fmt: skip
        if proof.reason:
            print(f"    {proof.reason!r}")
        if not proof.evidence:
            continue
        evidence = service.evidence(proof.evidence)
        made = evidence.versions
        print(f"    {proof.evidence}, {evidence.at:%Y-%m-%d %H:%M} UTC, product {made.product!r}, "
              f"ProvenScan {made.code}, library {made.library}")  # fmt: skip
        for one in evidence.exchanges:
            print(f"    {one.part} {one.id}: {one.request!r} {one.body!r} -> {one.status} "
                  f"{one.reply!r}")  # fmt: skip
        if evidence.left_out:
            print(f"    and {evidence.left_out} more in the gateway's log")


def _learn(project: str) -> None:
    """Remember the decision. It's saved already, so a fault here mustn't undo it."""
    from provenscan.learning.cli import classroom  # it needs this module

    try:
        classroom().collect(project)
    except (ConsentError, OSError, sqlite3.Error, ValueError) as error:
        print(f"the decision is saved, but learning couldn't note it: {error}", file=sys.stderr)


def run(args: argparse.Namespace) -> int:
    code = _run(args)
    if args.action in ("confirm", "reject", "severity", "merge", "split"):
        _learn(desk().get(args.id).project)
    return code


def _run(args: argparse.Namespace) -> int:
    service = desk()
    match args.action:
        case "list":
            found = service.findings(args.project)
            print("\n".join(map(_line, found)) or "nothing was found")
        case "show":
            _show(service, service.get(args.id))
        case "history":
            for entry in service.history(args.id):
                state = entry.body["state"]
                print(f"{entry.at}  {entry.by!r}: {entry.action} -> {state} ({entry.reason!r})")
        case "confirm":
            print(_line(service.confirm(
                args.id, args.by, severity=args.severity, reason=args.reason
            )))  # fmt: skip
        case "reject":
            print(_line(service.reject(args.id, args.by, args.reason)))
        case "severity":
            print(_line(service.set_severity(args.id, args.severity, args.by, args.reason)))
        case "merge":
            print(_line(service.merge(args.id, args.other, args.by, args.reason)))
        case "split":
            print(_line(service.split(args.id, args.endpoint, args.by, args.reason)))
        case _:
            path = ready.data() / "runs.db"
            if not path.exists():
                raise FindingError("no run has been recorded yet")
            notes = service.waiting(args.project, Ledger(path), args.run)
            print("\n".join(map(ascii, notes)) or "nothing is waiting, so the report can be final")
            return 1 if notes else 0
    return 0
