"""The `provenscan learning` commands."""

import argparse
import os
from pathlib import Path
from typing import Any

from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.findings.cli import desk
from provenscan.learning.false_alarms import FilterModel, NotEnoughData, train_filter
from provenscan.learning.feedback import verdicts
from provenscan.learning.lessons import Lesson
from provenscan.learning.service import Learning
from provenscan.runners import ready


def add(modules: Any) -> None:  # noqa: ANN401
    learning = modules.add_parser("learning", help="learn from reviewers' decisions")
    actions = learning.add_subparsers(dest="action", required=True)

    def action(name: str, text: str, what: str = "", *, person: bool = True) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        if what:
            command.add_argument(what)
        if person:
            command.add_argument("--by", required=True, help="your full name")
        return command

    action("collect", "take in a project's decisions, and draft lessons", "project", person=False)
    action("status", "say what was learned so far", person=False)
    action("lessons", "list all lessons", person=False)
    action("show", "show a lesson and the decisions behind it", "id", person=False)
    approve = action("approve", "let the tester use a lesson, after a release", "id")
    approve.add_argument("--advice", default="", help="better words for it")
    action("refuse", "don't use a lesson, or not any more", "id").add_argument(
        "--reason", required=True
    )
    offer = action("offer", "confirm that a text has no identifying details", "id")
    offer.add_argument("--advice", required=True, help="the text for other projects")
    action("agree", "as the owner, share exactly the offered text", "id")
    action("build", "package approved lessons and the model as a new bundle")
    action("bundles", "list bundles, and what became of them", person=False)
    action("rollback", "go back to the bundle before this one").add_argument(
        "--reason", required=True
    )
    action("queue", "list what waits for a review, in a useful order", "project", person=False)


def classroom() -> Learning:
    data = ready.data()
    data.mkdir(parents=True, exist_ok=True)

    def texts(project: str) -> list[str]:
        if not ready.search().exists():
            return []
        from provenscan.library.store import project_texts  # it needs large packages

        return project_texts(ready.search(), project)

    consent = Path(os.environ.get("PROVENSCAN_CONSENT_DB", "data/consent.db"))
    return Learning(Store(data / "learning.db", about="learning"), desk(),
                    ConsentService(Store(consent)), texts)  # fmt: skip


def _line(lesson: Lesson) -> str:
    scope = "for all projects" if lesson.scope == "shared" else f"only for {lesson.project!r}"
    return f"{lesson.id}  {lesson.entry}, {lesson.state}, {scope}: {lesson.advice!r}"


def _describe(model: FilterModel | NotEnoughData) -> str:
    if isinstance(model, NotEnoughData):
        return f"no false-alarm model yet: {model}. Only lessons are used"
    tested = model.tested
    return "\n".join([
        f"false-alarm model: trained on {model.confirmed} confirmed and {model.rejected} rejected",
        f"  tested on {tested.findings} findings of {tested.projects} projects, each left out of "
        "training once",
        f"  it marked {tested.marked}, and {tested.right} of those were false alarms. There were "
        f"{tested.false_alarms} in all",
        f"  {'better' if tested.helps else 'NO better'} than always guessing the average "
        f"(mistakes {tested.error:.3f}, guess {tested.guess_error:.3f})",
    ])  # fmt: skip


def _status(learning: Learning) -> None:
    feedback, live = learning.feedback(), learning.live()
    print(f"decisions: {len(feedback)}, about {len({one.finding for one in feedback})} findings")
    if copied := sum(one.copied > 0 for one in feedback):
        print(f"  copied project text was cut out of {copied} reasons")
    print(f"findings with a clear answer: {len(verdicts(feedback))}")
    states = [one.state for one in learning.lessons()]
    print(
        "lessons: " + ", ".join(f"{states.count(s)} {s}" for s in ("draft", "approved", "refused"))
    )
    print(_describe(train_filter(feedback)))
    print(f"live bundle: {live.name}")


def _show(learning: Learning, lesson: Lesson) -> None:
    print(_line(lesson))
    if lesson.offered and lesson.scope == "project":
        print(f"  offered to other projects, waiting for the owner: {lesson.offered!r}")
    print(f"  {learning.standing(lesson)} of {len(lesson.evidence)} decisions still stand")
    for one in learning.feedback():
        if one.finding in lesson.evidence:
            cut = f", {one.copied} pieces of project text cut out" if one.copied else ""
            print(
                f"  {one.finding}  {one.at:%Y-%m-%d} {one.by!r}: {one.action}, {one.reason!r}{cut}"
            )


def _queue(learning: Learning, project: str) -> None:
    waiting, notes, no_model = learning.queue(project)
    print(f"{len(waiting)} findings wait for a review")
    if no_model:
        print(f"no false-alarm estimate: {no_model}")
    for one in waiting:
        finding = one.finding
        label = f"  [{one.label}]" if one.label else ""
        print(f"{finding.id}  {finding.entry_id} {finding.severity}: "
              f"{', '.join(finding.endpoints)!r}{label}")  # fmt: skip
        for note in notes.get(finding.entry_id, []):
            print(f"    earlier: {note!r}")


def run(args: argparse.Namespace) -> int:
    learning = classroom()
    match args.action:
        case "collect":
            print(f"new decisions: {learning.collect(args.project)}")
            for lesson in learning.propose():
                print(f"draft {_line(lesson)}")
        case "status":
            _status(learning)
        case "lessons":
            print("\n".join(map(_line, learning.lessons())) or "there are no lessons yet")
        case "show":
            _show(learning, learning.lesson(args.id))
        case "approve":
            print(_line(learning.approve(args.id, args.by, args.advice)))
        case "refuse":
            print(_line(learning.refuse(args.id, args.by, args.reason)))
        case "offer":
            learning.offer(args.id, args.by, args.advice)
            print("the owner must agree to this text now: provenscan learning agree")
        case "agree":
            print(_line(learning.agree(args.id, args.by)))
        case "build":
            bundle = learning.build(args.by)
            print(f"bundle v{bundle.version}: {len(bundle.lessons)} lessons, "
                  f"{'a model' if bundle.model else f'no model, {bundle.model_note}'}")  # fmt: skip
            why_not = learning.why_untestable(bundle.version)
            print(f"it can't go live: {why_not}" if why_not else
                  f"next: provenscan evaluation release --bundle {bundle.version}")  # fmt: skip
        case "bundles":
            for version, state in learning.bundles():
                print(f"v{version}  {state}")
        case "rollback":
            print(f"live now: {learning.rollback(args.by, args.reason).name}")
        case _:
            _queue(learning, args.project)
    return 0
