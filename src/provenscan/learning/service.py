"""Feedback, lessons and bundles of every project, in one sealed history."""

from collections.abc import Callable, Collection, Iterable
from datetime import UTC, datetime
from typing import Any, TypeVar
from uuid import uuid4

from pydantic import BaseModel, ValidationError

from provenscan.consent.approvals import same_person
from provenscan.consent.models import ConsentError
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Entry, History, Store
from provenscan.findings.models import Evidence, Finding, FindingError
from provenscan.findings.service import FindingsService
from provenscan.learning import false_alarms, lessons
from provenscan.learning.bundle import (
    Active,
    Bundle,
    Verdict,
    notes_for_reviewers,
    protected_version,
    why_not,
)
from provenscan.learning.false_alarms import NotEnoughData, Queued, train_filter
from provenscan.learning.feedback import (
    Feedback,
    action_of,
    features,
    feedback_id,
    make,
    project_texts,
    verdicts,
)
from provenscan.learning.lessons import LearningError, Lesson, check_advice, identifying

_LIVE = "live"
Kept = TypeVar("Kept", bound=BaseModel)


class Learning:
    def __init__(
        self, store: Store, findings: FindingsService, consent: ConsentService,
        texts: Callable[[str], Iterable[str]] = lambda project: (),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        protected: Callable[[], str] = protected_version,
    ) -> None:  # fmt: skip
        """`texts` gives the project's documents, to notice words that were copied from there."""
        self._store, self._findings, self._consent = store, findings, consent
        self._texts, self._clock, self._protected = texts, clock, protected

    # Reading and saving

    @staticmethod
    def _all(history: History, kind: str, model: type[Kept]) -> list[Kept]:
        return [model.model_validate(entry.body) for name, entry in history.newest().items()
                if name.startswith(f"{kind}-")]  # fmt: skip

    def _save(
        self, history: History, name: str, by: str, action: str, reason: str, body: BaseModel
    ) -> None:
        if not by.strip() or not reason.strip():
            raise LearningError("a name and a reason are both needed")
        history.append(name, self._clock(), by.strip(), action, reason.strip(),
                       body.model_dump(mode="json"))  # fmt: skip

    def check_lead(self, by: str) -> str:
        if not any(same_person(by, lead) for lead in self._consent.security_leads()):
            raise LearningError("only a security lead can do this")
        return by.strip()

    # Feedback

    def _evidence(self, finding: Finding) -> dict[str, Evidence]:
        found: dict[str, Evidence] = {}
        for name in {one.evidence for one in finding.proofs if one.evidence}:
            try:
                found[name] = self._findings.evidence(name)
            except FindingError:  # its agreed time is over
                continue
        return found

    def collect(self, project: str) -> int:
        """Store what reviewers decided. It may be called again, and then adds only what is new."""
        texts: list[str] | None = None
        new = 0
        decided = [one for one in self._findings.decisions(project) if action_of(one)]
        with self._store.open() as history:
            for entry in decided:
                if history.latest(feedback_id(entry)):
                    continue
                texts = list(self._texts(project)) if texts is None else texts
                evidence = self._evidence(Finding.model_validate(entry.body))
                if made := make(entry, evidence, texts):
                    self._save(history, made.id, "code", "collect", "a reviewer decided", made)
                    new += 1
        return new

    def feedback(self) -> list[Feedback]:
        with self._store.open() as history:
            return self._all(history, "FB", Feedback)

    # Lessons

    def propose(self) -> list[Lesson]:
        """Draft lessons from repeated decisions. Return those that are new or have changed."""
        changed: list[Lesson] = []
        with self._store.open() as history:
            known = self._all(history, "LS", Lesson)
            refused = {(one.action, name) for one in known if one.state == "refused"
                       for name in one.evidence}  # fmt: skip
            decided = [one for one in self._all(history, "FB", Feedback)
                       if (one.action, one.finding) not in refused]  # fmt: skip
            for draft in lessons.propose_lessons(decided):
                same = [one for one in known
                        if (one.project, one.entry, one.action)
                        == (draft.project, draft.entry, draft.action)
                        and set(one.evidence) & set(draft.evidence)]  # fmt: skip
                if not same:
                    lesson = Lesson(id=f"LS-{uuid4().hex[:8]}", **draft.model_dump())
                elif same[0].state == "draft" and same[0].evidence != draft.evidence:
                    lesson = same[0].model_copy(
                        update={"advice": draft.advice, "evidence": draft.evidence}
                    )
                else:
                    continue  # it's approved already, or nothing is new
                self._save(history, lesson.id, "code", "draft", "decisions repeat", lesson)
                changed.append(lesson)
        return changed

    def lessons(self) -> list[Lesson]:
        with self._store.open() as history:
            return self._all(history, "LS", Lesson)

    def lesson(self, lesson_id: str) -> Lesson:
        with self._store.open() as history:
            return self._lesson(history, lesson_id)

    @staticmethod
    def _lesson(history: History, lesson_id: str) -> Lesson:
        entry = history.latest(lesson_id) if lesson_id.startswith("LS-") else None
        if not entry:
            raise LearningError(f"there is no lesson with ID {lesson_id}")
        return Lesson.model_validate(entry.body)

    def standing(self, lesson: Lesson) -> int:
        """How many of the decisions behind it still say the same."""
        if not lesson.for_the_tester:
            return len(lesson.evidence)
        now = {one.finding: one.action for one in verdicts(self.feedback())}
        return sum(now.get(finding) == lesson.action for finding in lesson.evidence)

    def _sources(self, lesson: Lesson) -> list[str]:
        """The project's text that we still have, to compare a new wording with."""
        texts = list(self._texts(lesson.project))
        for name in lesson.evidence:
            try:
                finding = self._findings.get(name)
            except FindingError:
                continue
            texts += project_texts(finding, self._evidence(finding).values())
        return texts

    def approve(self, lesson_id: str, by: str, advice: str = "") -> Lesson:
        """Only now may the tester use it, and only after a release."""
        by = self.check_lead(by)
        with self._store.open() as history:
            lesson = self._lesson(history, lesson_id)
            if lesson.state != "draft":
                raise LearningError(f"{lesson_id} is {lesson.state} already")
            text = check_advice(advice or lesson.advice, self._sources(lesson))
            done = lesson.model_copy(
                update={
                    "state": "approved",
                    "advice": text,
                    "approved_by": by,
                    "approved_at": self._clock(),
                }
            )
            self._save(history, lesson_id, by, "approve", "approved as written", done)
            return done

    def refuse(self, lesson_id: str, by: str, reason: str) -> Lesson:
        """Also takes back an approval. A live bundle keeps the lesson until the next one."""
        by = self.check_lead(by)
        with self._store.open() as history:
            lesson = self._lesson(history, lesson_id)
            done = lesson.model_copy(update={"state": "refused"})
            self._save(history, lesson_id, by, "refuse", reason, done)
            return done

    # Sharing

    def _owner(self, project: str) -> str:
        found = [one.details.owner for one in self._consent.records()
                 if one.details.project == project and not one.missing]  # fmt: skip
        if not found:
            raise LearningError(f"there is no approved permission for {project!r}")
        return found[-1]

    def offer(self, lesson_id: str, by: str, advice: str) -> Lesson:
        """A reviewer confirms that this text says nothing that would give the project away."""
        by = self.check_lead(by)
        with self._store.open() as history:
            lesson = self._lesson(history, lesson_id)
            if lesson.state != "approved" or lesson.scope == "shared":
                raise LearningError("only an approved, private lesson can be offered to others")
            text = check_advice(advice, self._sources(lesson))
            if found := identifying(text, [lesson.project, self._owner(lesson.project)]):
                raise LearningError(f"this text would give the project away: {', '.join(found)}")
            done = lesson.model_copy(update={"offered": text, "cleaned_by": by})
            self._save(history, lesson_id, by, "offer", "no identifying details are left", done)
            return done

    def agree(self, lesson_id: str, by: str) -> Lesson:
        """The owner agrees to exactly the offered text. Without this, it stays private."""
        with self._store.open() as history:
            lesson = self._lesson(history, lesson_id)
            if lesson.state != "approved" or lesson.scope == "shared" or not lesson.offered:
                raise LearningError("a reviewer must first offer a text without any details")
            if not same_person(by, self._owner(lesson.project)):
                raise LearningError("only the project's owner can agree to share a lesson")
            if same_person(by, lesson.cleaned_by):
                raise LearningError("the reviewer and the owner must be different people")
            done = lesson.model_copy(update={
                "scope": "shared", "advice": lesson.offered, "agreed_by": by.strip(),
            })  # fmt: skip
            # Their name is only in the lesson, where it can be deleted later.
            self._save(history, lesson_id, "the owner", "share", "agreed to this text", done)
            return done

    # Bundles

    @staticmethod
    def _stack(history: History) -> list[int]:
        """Released bundles, the live one last."""
        entry = history.latest(_LIVE)
        return list(entry.body["stack"]) if entry else []

    @staticmethod
    def _bundle(history: History, version: int) -> Bundle:
        entry = history.latest(f"B-{version}")
        if not entry:
            raise LearningError(f"there is no bundle v{version}")
        try:
            return Bundle.model_validate(entry.body)
        except ValidationError as error:
            raise LearningError(f"bundle v{version} can't be loaded") from error

    def build(self, by: str) -> Bundle:
        """Package every approved lesson, and the model if it's any good."""
        by = self.check_lead(by)
        with self._store.open() as history:
            model = train_filter(self._all(history, "FB", Feedback))
            note = ""
            if isinstance(model, NotEnoughData):
                model, note = None, str(model)
            elif not model.tested.helps:
                model, note = None, "the model was no better than always guessing the average"
            approved = [one for one in self._all(history, "LS", Lesson) if one.state == "approved"]
            earlier = [entry.record_id for entry in history.newest().values()
                       if entry.record_id.startswith("B-")]  # fmt: skip
            bundle = Bundle(
                version=len(earlier) + 1, lessons=tuple(sorted(approved, key=lambda one: one.id)),
                model=model, model_note=note, protected=self._protected(), made_by=by,
                made_at=self._clock(),
            )  # fmt: skip
            if not bundle.lessons and not model:
                raise LearningError(f"there is nothing to package: no approved lesson, and {note}")
            self._save(history, f"B-{bundle.version}", by, "build", "a new candidate", bundle)
            return bundle

    def bundle(self, version: int) -> Bundle:
        with self._store.open() as history:
            return self._bundle(history, version)

    def bundles(self) -> list[tuple[int, str]]:
        """Each bundle's number, and what became of it."""
        with self._store.open() as history:
            stack, found = self._stack(history), list[tuple[int, str]]()
            for name in history.newest():
                if not name.startswith("B-"):
                    continue
                version = int(name[2:])
                tested = history.latest(f"V-{version}")
                state = tested.action if tested else "not tested yet"
                if version in stack:
                    state = "live" if version == stack[-1] else "released, and can come back"
                elif state == "release":
                    state = "taken back"
                found.append((version, state))
            return found

    def live(self) -> Active:
        """The bundle in use. If it can't be loaded, the one before it, with a note."""
        with self._store.open() as history:
            failed: list[str] = []
            for version in reversed(self._stack(history)):
                try:
                    return Active(self._bundle(history, version), "; ".join(failed))
                except LearningError as error:
                    failed.append(str(error))
            return Active(None, "; ".join(failed))

    def why_untestable(self, version: int) -> str:
        """Ask this before spending tokens and a use of the final exam."""
        with self._store.open() as history:
            bundle = self._bundle(history, version)
            if history.latest(f"V-{version}"):
                return f"bundle v{version} was tested already, so build a new one"
        if not bundle.changes_the_tester:
            return "it has no advice for the tester, so neither rate can change"
        if bundle.protected != self._protected():
            return "tests, gateway, consent or score rules have changed since it was made"
        return ""

    def settle(self, verdict: Verdict, by: str) -> list[str]:
        """Release the bundle, or keep it out for good. Return what spoke against it."""
        by = self.check_lead(by)
        with self._store.open() as history:
            name = f"V-{verdict.version}"
            if history.latest(name):
                raise LearningError(f"bundle v{verdict.version} was tested already")
            bundle, stack = self._bundle(history, verdict.version), self._stack(history)
            live = stack[-1] if stack else 0
            reasons = why_not(bundle, verdict, live, self._protected())
            action = "not released" if reasons else "release"
            self._save(history, name, by, action, "; ".join(reasons) or "it did better", verdict)
            if not reasons:
                self._set_live(history, [*stack, bundle.version], by, "release", "it did better")
            return reasons

    def _set_live(
        self, history: History, stack: list[int], by: str, action: str, reason: str
    ) -> None:
        if not reason.strip():
            raise LearningError("a reason is needed")
        history.append(_LIVE, self._clock(), by, action, reason.strip(), {"stack": stack})

    def rollback(self, by: str, reason: str) -> Active:
        """Back to the bundle before this one, in one step."""
        by = self.check_lead(by)
        with self._store.open() as history:
            if not (stack := self._stack(history)):
                raise LearningError("no bundle is live")
            self._set_live(history, stack[:-1], by, "rollback", reason)
        return self.live()

    # The review queue

    def queue(self, project: str) -> tuple[list[Queued], dict[str, list[str]], str]:
        """What waits for a review, lessons for the reviewer, and why there is no estimate."""
        bundle = self.live().bundle
        waiting = [one for one in self._findings.findings(project) if one.state == "proven"]
        model = bundle.model if bundle else None
        known = {one.id: features(one, self._evidence(one)) for one in waiting} if model else {}
        note = "" if model else (bundle.model_note if bundle else "") or self._no_model()
        notes = dict(notes_for_reviewers(bundle.lessons if bundle else (), project))
        return false_alarms.queue(waiting, known, model), notes, note

    def _no_model(self) -> str:
        made = train_filter(self.feedback())
        return str(made) if isinstance(made, NotEnoughData) else "no released bundle has one yet"

    # When the agreed time is over

    def forget(self, projects: Collection[str]) -> int:
        """Delete these projects' feedback and private lessons, also from every bundle.

        A shared lesson stays, because its owner agreed, but nothing leads back to the project."""

        def cleaned(lesson: dict[str, Any]) -> dict[str, Any] | None:
            if lesson["project"] not in projects:
                return lesson
            if lesson["scope"] != "shared":
                return None
            return lesson | {"project": "", "evidence": [], "agreed_by": "(deleted)"}

        def change(entry: Entry) -> dict[str, Any] | None:
            kind, body = entry.record_id.partition("-")[0], entry.body
            if kind == "FB":
                return None if body["project"] in projects else body
            if kind == "LS":
                return cleaned(body)
            if kind == "B":
                return body | {"lessons": [x for one in body["lessons"] if (x := cleaned(one))]}
            return body

        if not projects:
            return 0
        with self._store.open() as history:
            return history.rewrite(change, self._clock(), "code", "the agreed time is over")


def lessons_for_a_run(learning: Callable[[], Learning]) -> Active:
    """For a run. If the history itself can't be trusted, the tester works without lessons."""
    try:
        return learning().live()
    except (ConsentError, ValidationError) as error:
        return Active(None, f"lessons can't be used: {error}")
