"""Measure search with labelled questions, and set the threshold from half of them."""

import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, TypeAdapter

from provenscan.library.catalogue import Catalogue, EntryApproval, read_entries, source_ids
from provenscan.library.embedding import Embedder
from provenscan.library.passages import (
    Kind,
    entry_document,
    read_guides,
    read_project_document,
)
from provenscan.library.search import (
    LEAST_PROJECT,
    LEAST_SHARED,
    KnowledgeLibrary,
    Passage,
    Way,
)
from provenscan.library.store import Store

TARGET = 0.9
LIMITS = (
    "- The same author wrote the questions, the labels and the tests. A security reviewer should "
    "add their own questions.",
    "- The sets are small, so one question can move a result by 3 to 8 points. The gap between "
    "combined search and meaning alone is too small to be sure of.",
    "- The scores of all the questions about tests and guides were seen once before their rule was "
    "chosen, so their test questions weren't completely fresh.",
    "- The project questions use two short, invented documents. The first threshold for them did "
    "badly on new questions, so it was set again with more, and tested with others.",
    "- Every complete test counted as approved for this measurement only. It approves nothing.",
)
WAYS: dict[str, tuple[Way, ...]] = {
    "Keyword only": ("keyword",),
    "Meaning only": ("meaning",),
    "Combined": ("keyword", "meaning"),
}


class Question(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: Literal["plain", "exact", "none", "project", "project-none"]
    project: str = ""
    """The sample project that the question is about, if any."""
    use: Literal["tuning", "test"]
    """Tuning questions set the thresholds, and test questions check them."""
    q: str
    right: tuple[str, ...] = ()
    """Empty when the library has no answer."""

    def answered_by(self, passage: Passage) -> bool:
        for label in self.right:
            document, _, heading = label.partition("#")
            if passage.document == document and heading in passage.section:
                return True
        return False


class Result(BaseModel):
    question: Question
    found: dict[str, list[Passage]]
    """The top 5 for each way of searching, before the threshold."""

    def hit(self, way: str, least: float = 0) -> bool:
        return any(self.question.answered_by(p) for p in self.found[way] if p.relevance >= least)

    def empty(self, least: float) -> bool:
        return all(p.relevance < least for p in self.found["Combined"])


def read_questions(data: Path) -> list[Question]:
    raw: object = yaml.safe_load((data / "questions.yaml").read_text())
    return TypeAdapter(list[Question]).validate_python(raw)


def counts(results: Sequence[Result], least: float) -> tuple[int, int, int, int]:
    """Answered questions with a right passage, all of them, unanswerable ones left empty, all."""
    real = [r for r in results if r.question.right]
    none = [r for r in results if not r.question.right]
    return (
        sum(r.hit("Combined", least) for r in real), len(real),
        sum(r.empty(least) for r in none), len(none),
    )  # fmt: skip


def best_threshold(results: Sequence[Result]) -> float:
    """The best value for both kinds of question that still finds enough of the right passages."""
    scores: dict[float, float] = {}
    for step in range(200):
        least = step / 200
        hits, real, empty, none = counts(results, least)
        if hits / real >= TARGET:
            scores[least] = hits / real + empty / none
    if not scores:
        return 0
    best = [least for least, score in scores.items() if score == max(scores.values())]
    return best[len(best) // 2]


def run_questions(data: Path, embedder: Embedder) -> list[Result]:
    """Search a temporary library in which every complete entry counts as approved."""
    entries, _ = read_entries(data / "catalogue", source_ids(data))
    approvals = [
        EntryApproval(id=e.id, version=e.version, digest=e.digest, by="measuring", at=now)
        for now in [datetime.now(UTC)]
        for e in entries
    ]
    with tempfile.TemporaryDirectory() as folder:
        store = Store(Path(folder) / "library.db", embedder)
        store.replace_shared([*map(entry_document, entries), *read_guides(data)])
        samples = sorted((data / "sample_project").iterdir())
        store.add([read_project_document(path, path.stem) for path in samples])
        library = KnowledgeLibrary(Catalogue(entries, approvals), store, embedder, 0, 0)

        def ask(question: Question, ways: tuple[Way, ...]) -> list[Passage]:
            if question.project:
                kinds: tuple[Kind, ...] = ("project",)
                return library.search(
                    question.q, project_id=question.project, kinds=kinds, ways=ways
                )
            return library.search(question.q, project_id="another", ways=ways)

        return [
            Result(question=q, found={name: ask(q, ways) for name, ways in WAYS.items()})
            for q in read_questions(data)
        ]


class Group(BaseModel):
    """Questions that share a threshold."""

    name: str
    least: float
    tuning: list[Result]
    test: list[Result]


def groups(results: Sequence[Result]) -> list[Group]:
    made: list[Group] = []
    for name, least, project in (
        ("tests and guides", LEAST_SHARED, False),
        ("a project's own documents", LEAST_PROJECT, True),
    ):
        some = [r for r in results if bool(r.question.project) == project]
        tuning = [r for r in some if r.question.use == "tuning"]
        test = [r for r in some if r.question.use == "test"]
        made.append(Group(name=name, least=least, tuning=tuning, test=test))
    return made


def _share(part: int, whole: int) -> str:
    return f"{part} of {whole} ({part / whole:.0%})"


def _recall_table(results: Sequence[Result]) -> list[str]:
    real = [r for r in results if r.question.right]
    kinds = {"Plain wording": "plain", "Exact terms": "exact", "Project documents": "project"}
    lines = [f"| Search | {' | '.join(kinds)} | All |", "|---|---|---|---|---|"]
    for way in WAYS:
        sets = [[r for r in real if r.question.type == kind] for kind in kinds.values()]
        cells = [_share(sum(r.hit(way) for r in some), len(some)) for some in (*sets, real)]
        lines.append(f"| {way} | {' | '.join(cells)} |")
    return lines


def _threshold_table(made: Sequence[Group]) -> list[str]:
    lines = [
        "| Searching | Lowest relevance | Questions | Right passage in the top 5 "
        "| No answer, and none given |",
        "|---|---|---|---|---|",
    ]
    for group in made:
        for name, some in (("Used to set it", group.tuning), ("**Not used**", group.test)):
            hits, real, empty, none = counts(some, group.least)
            cells = f"{_share(hits, real)} | {_share(empty, none)}"
            lines.append(f"| {group.name.capitalize()} | {group.least} | {name} | {cells} |")
    return lines


def _mistakes(made: Sequence[Group]) -> list[str]:
    lines: list[str] = []
    for group in made:
        for r in (*group.tuning, *group.test):
            if r.question.right and not r.hit("Combined", group.least):
                lines.append(f"- Missed: {r.question.q}")
            elif not r.question.right and not r.empty(group.least):
                lines.append(f"- Gave a weak match: {r.question.q}")
    return sorted(lines, reverse=True)


def report(results: Sequence[Result], embedder: Embedder) -> str:
    made = groups(results)
    unanswerable = sum(not r.question.right for r in results)
    return "\n".join(
        [
            "# How well search works",
            "",
            "Written by `provenscan library measure`. Don't edit it by hand.",
            "",
            f"Search model: `{embedder.name}`. Questions: {len(results)}, of which {unanswerable} "
            "have no answer in the library.",
            "",
            "## Is a right passage in the top 5?",
            "Before the threshold. Many questions have several right passages, and one is enough.",
            "",
            *_recall_table(results),
            "",
            "## With the threshold",
            "Some questions set each threshold. The others show how it does on questions that "
            "didn't set it.",
            "",
            *_threshold_table(made),
            "",
            "## What it got wrong with the threshold",
            *_mistakes(made),
            "",
            "## How far to trust this",
            *LIMITS,
            "",
        ]
    )
