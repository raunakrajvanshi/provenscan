"""The `provenscan agent` commands."""

import argparse
from typing import Any

from provenscan.core.planner import Job, Ledger, RunError
from provenscan.findings.cli import desk
from provenscan.runners import ready


def add(modules: Any) -> None:  # noqa: ANN401
    agent = modules.add_parser("agent", help="see what the AI tester did, and review it")
    actions = agent.add_subparsers(dest="action", required=True)
    actions.add_parser("ready", help="say what a real run still needs")
    actions.add_parser("jobs", help="list a run's tests, endings and coverage").add_argument("run")
    review = actions.add_parser("review", help='decide whether "not applicable" is right')
    review.add_argument("run")
    review.add_argument("test")
    answer = review.add_mutually_exclusive_group(required=True)
    answer.add_argument("--accept", action="store_true", help="the test doesn't apply")
    answer.add_argument("--reject", action="store_true", help="it does, so it lowers coverage")
    review.add_argument("--by", required=True, help="your full name")
    review.add_argument("--reason", required=True)


def _line(job: Job) -> str:
    # The AI wrote the reason, so control characters are shown as text.
    decided = {
        None: "",
        True: f", accepted by {job.reviewer}",
        False: f", rejected by {job.reviewer}",
    }
    waiting = ", waiting for a reviewer" if job.status == "not_applicable" else ""
    state = f"{job.status or 'not finished'}{decided[job.accepted] or waiting}"
    evidence = f" {list(job.evidence)}" if job.evidence else ""
    return f"{job.entry_id}  {state}: {job.reason!r}{evidence}"


def _ledger() -> Ledger:
    path = ready.data() / "runs.db"
    if not path.exists():
        raise RunError("no run has been recorded yet")
    return Ledger(path)


def run(args: argparse.Namespace) -> int:
    match args.action:
        case "ready":
            missing = ready.missing()
            print("\n".join(f"missing: {item}" for item in missing) or "ready")
            return 1 if missing else 0
        case "jobs":
            jobs = _ledger().jobs(args.run)
            if not jobs:
                raise RunError(f"there is no run with ID {args.run}")
            print("\n".join(map(_line, jobs)))
            print(f"coverage: {_ledger().coverage(args.run)}")
            for check in _ledger().checks(args.run):
                if check["verdict"] == "skipped":
                    print(f"{check['entry_id']}  skipped: {check['what']!r}. {check['reason']!r}")
                    continue
                verdict = f"{check['verdict']}{' (proven)' if check['proven'] else ''}"
                print(f"{check['case_id']}  {verdict}: {check['what']!r}. {check['reason']!r}")
            for left in _ledger().leftovers(args.run):
                print(f"LEFT BEHIND, please put it back: {left!r}")
        case _:
            print(
                _line(
                    desk().decide_test(
                        _ledger(),
                        args.run,
                        args.test,
                        accept=args.accept,
                        by=args.by,
                        reason=args.reason,
                    )
                )
            )
    return 0
