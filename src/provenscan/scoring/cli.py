"""The `provenscan score` commands."""

import argparse
import os
from pathlib import Path
from typing import Any

from provenscan.code_inspection.cli import inspector
from provenscan.consent.models import ConsentDetails
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.findings.cli import desk
from provenscan.gateway.records import Records
from provenscan.library.catalogue import (
    APPROVALS,
    LibraryError,
    read_approvals,
    read_entries,
    source_ids,
    why_not,
)
from provenscan.runners import ready
from provenscan.scoring.rules import read_rules
from provenscan.scoring.score import ScoreError, ScoreResult
from provenscan.scoring.service import SavedScore, ScoreService
from provenscan.versions import tests_version


def add(modules: Any) -> None:  # noqa: ANN401
    scoring = modules.add_parser("score", help="calculate a project's score and see earlier ones")
    actions = scoring.add_subparsers(dest="action", required=True)
    make = actions.add_parser("make", help="calculate the score of a run and keep it")
    make.add_argument("run")
    show = actions.add_parser("show", help="show a project's newest score, as it was calculated")
    show.add_argument("project")
    history = actions.add_parser("history", help="list every score of a project")
    history.add_argument("project")


def office() -> ScoreService:
    rules = read_rules()
    runs = ready.data() / "runs.db"
    return ScoreService(
        Store(ready.data() / "scores.db", about="scores"), desk(),
        Ledger(runs if runs.exists() else None), rules,
        why_not(rules, read_approvals(ready.library() / APPROVALS)),
        tests_version(ready.library()),
    )  # fmt: skip


def severity_of(entry_id: str) -> str:
    """How serious a lead would be if it were proven. It's only shown, so it needs no approval."""
    data = ready.library()
    entries, _ = read_entries(data / "catalogue", source_ids(data))
    if found := [one.severity for one in entries if one.id == entry_id]:
        return found[0]
    raise LibraryError(f"the library has no test {entry_id}")


def permission(run_id: str) -> ConsentDetails:
    """What the owner agreed to for this run. So nobody has to name the project or the option."""
    gateway = Path(os.environ.get("PROVENSCAN_GATEWAY_DB", "data/gateway.db"))
    consent = Path(os.environ.get("PROVENSCAN_CONSENT_DB", "data/consent.db"))
    if not gateway.exists() or not consent.exists():
        raise ScoreError("no run has been recorded yet")
    with Records(gateway).open() as db:
        found = db.runs(run_id) if run_id else []
    if not found:
        raise ScoreError(f"there is no run with ID {run_id}")
    return ConsentService(Store(consent)).get(found[0].consent_id).details


def _share(result: ScoreResult) -> str:
    """Rounded down, so that 79.96% never looks like 80%."""
    if not result.counted:
        return "no tests"
    tenths = 1000 * result.completed // result.counted
    return f"{result.completed} of {result.counted} tests ({tenths // 10}.{tenths % 10}%)"


def _headline(saved: SavedScore) -> str:
    result = saved.result
    if result.total is None:
        return "no score, because the check is incomplete"
    draft = " (draft)" if result.status == "draft" else ""
    return f"{result.total} out of 100, {result.label}{draft}"


def _show(saved: SavedScore) -> None:
    """Reasons come from outside, so control characters are shown as text."""
    result = saved.result
    print(f"{ascii(saved.project)}: {_headline(saved)}")
    for reason in result.reasons:
        print(f"  {reason}")
    for area in result.areas:
        points = f"{area.points} of {area.weight}" if area.applies else "doesn't apply"
        print(f"  {area.name}: {points}")
    if result.limit and result.raw is not None and result.raw > result.limit.most:
        print(f"  limited to {result.limit.most} by an open {result.limit.because} problem, "
              f"otherwise {result.raw}")  # fmt: skip
    for one in result.deductions:
        places = f", {one.endpoints} endpoints" if one.endpoints > 1 else ""
        print(f"  -{one.points}  {one.finding_id}  {one.entry_id} {one.severity}{places}")
    for lead in result.leads:
        print(f"  -0  {lead.id}  {lead.entry_id} {lead.severity}, only seen in the code")
    print(f"  coverage: {_share(result)}")
    for test in result.missing:
        print(f"    missing {test.entry_id}: {test.reason!r}")
    if result.waiting:
        print("  not final yet:")
    for note in result.waiting:
        print(f"    {ascii(note)}")
    print(f"  run {saved.run_id}, {saved.at:%Y-%m-%d %H:%M} UTC, option {result.option}, "
          f"rules version {result.rules_version}")  # fmt: skip


def run(args: argparse.Namespace) -> int:
    if args.action == "make":
        details = permission(args.run)
        code = inspector()
        if code.record(args.run):
            code.settle(args.run, desk())
        found = code.seen_only(args.run, severity_of)
        saved = office().make(details.project, args.run, details.option, found)
        _show(saved)
        return 1 if saved.result.status == "incomplete" else 0
    scores = office().history(args.project)
    if not scores:
        raise ScoreError(f"there is no score for {args.project!r}")
    if args.action == "show":
        _show(scores[-1])
        return 0
    for one in scores:
        print(f"{one.at:%Y-%m-%d %H:%M}  {one.run_id}  {_headline(one)}, "
              f"rules version {one.result.rules_version}")  # fmt: skip
    return 0
