"""The measuring itself: labels, halves, counts and the threshold."""

from provenscan.library.measure import (
    Question,
    Result,
    best_threshold,
    counts,
    groups,
    read_questions,
)
from provenscan.library.passages import entry_document, read_guides, read_project_document
from provenscan.library.search import Passage
from tests.library_world import DATA, ENTRIES

QUESTIONS = read_questions(DATA)
KINDS = {"plain", "exact", "none", "project", "project-none"}
SAMPLES = [read_project_document(p, "s") for p in (DATA / "sample_project").iterdir()]


def passage(document: str, relevance: float, section: str = "Top > Signing") -> Passage:
    return Passage(
        document=document, kind="guide", title="t", version="1", section=section, text="text",
        project_id="", relevance=relevance,
    )  # fmt: skip


def result(right: str | None, *found: Passage) -> Result:
    kind = "plain" if right else "none"
    question = Question(type=kind, use="test", q="q", right=(right,) if right else ())
    return Result(question=question, found={"Combined": list(found)})


def test_there_are_enough_questions_of_each_type() -> None:
    types = [question.type for question in QUESTIONS]
    assert len(types) >= 60 and set(types) == KINDS
    assert len(set(QUESTIONS)) == len(QUESTIONS)
    assert all(
        bool(question.right) == (not question.type.endswith("none")) for question in QUESTIONS
    )


def test_every_label_and_every_entry_is_real() -> None:
    documents = [*map(entry_document, ENTRIES), *read_guides(DATA), *SAMPLES]
    places = [(d.id, s.heading) for d in documents for s in d.sections]
    labels = {label for question in QUESTIONS for label in question.right}
    for label in labels:
        document, _, heading = label.partition("#")
        assert any(d == document and heading in h for d, h in places), label
    assert {entry.id for entry in ENTRIES} <= labels


def test_a_label_needs_the_right_document_and_heading() -> None:
    question = Question(type="plain", use="test", q="q", right=("guide#Signing",))
    assert question.answered_by(passage("guide", 1))
    assert not question.answered_by(passage("guide", 1, "Top > Other"))
    assert not question.answered_by(passage("other", 1))


def test_every_type_both_sets_and_tests_a_threshold() -> None:
    for use in ("tuning", "test"):
        assert {q.type for q in QUESTIONS if q.use == use} == KINDS
    results = [Result(question=q, found={"Combined": []}) for q in QUESTIONS]
    made = groups(results)
    assert sum(len(group.tuning) + len(group.test) for group in made) == len(QUESTIONS)
    assert all(r.question.use == "test" for group in made for r in group.test)


def test_the_threshold_separates_answers_from_weak_matches() -> None:
    results = [
        result("guide", passage("guide", 0.8)),
        result("guide", passage("other", 0.9), passage("guide", 0.7)),
        result(None, passage("guide", 0.5)),
        result(None),
    ]
    assert counts(results, 0) == (2, 2, 1, 2)
    assert counts(results, 0.75) == (1, 2, 2, 2)
    least = best_threshold(results)
    assert 0.5 < least <= 0.7 and counts(results, least) == (2, 2, 2, 2)


def test_the_threshold_never_gives_up_too_many_answers() -> None:
    low = [result("guide", passage("guide", 0.3 + n / 100)) for n in range(5)]
    weak = [result(None, passage("guide", 0.5)) for _ in range(5)]
    high = [result("guide", passage("guide", 0.8)) for _ in range(15)]
    assert best_threshold([*low, *weak, *high]) <= 0.31
