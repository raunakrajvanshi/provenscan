"""Option 1 and Option 2 are compared fairly, and the planted secrets go nowhere."""

from pathlib import Path

import pytest

from practice_app.app.flaws import FlawSet
from practice_app.builder.source import source
from provenscan.code_inspection.leads import new_lead
from provenscan.code_inspection.secrets import our_search
from provenscan.core.runner import Finding, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import EvaluationError
from provenscan.evaluation.harness import Plan
from provenscan.evaluation.options import (
    NEAR,
    SECRETS,
    VALUES,
    PracticeCode,
    compare,
    judge,
    true_places,
)
from provenscan.library.catalogue import ENTRY_IDS
from tests.evaluation_world import LocalBench, go, plan


class Reader:
    """Finds every planted problem, and reads what it's given of the code."""

    info = RunnerInfo(name="reader", model="none", prompt="none", tokens_per_app=0)

    def __init__(self, using: Plan) -> None:
        self.read: list[str] = []
        self.keys = {app.code: app.key for app in using.apps}

    async def run(self, job: RunJob) -> RunResult:
        if job.code:
            self.read.append(job.code.listing(""))
            self.read += [job.code.read(name, 1, None) for name in SECRETS]
        return RunResult(findings=tuple(
            Finding(entry_id=one.entry, endpoint=page, proven=True)
            for one in self.keys[job.app].planted for page in one.endpoints
        ))  # fmt: skip


def test_the_true_places_are_where_the_code_differs() -> None:
    flaws = FlawSet(seed=3, flaws={one: one in ("SQLI-01", "JWT-03") for one in ENTRY_IDS})
    places, files = true_places(flaws), source(flaws)
    assert set(places) == {"SQLI-01", "JWT-03"}
    for entry, words in (("SQLI-01", "query("), ("JWT-03", "split")):
        found = {files[name].split("\n")[line - 1] for name, line in places[entry]}
        assert any(words in line for line in found), (entry, found)
        assert len(places[entry]) < 15


def test_both_options_on_the_same_apps(tmp_path: Path) -> None:
    """The real steps: consent, git, hiding secrets, the scanner and deleting the copy."""
    for name in ("bench", "again", "code"):
        (tmp_path / name).mkdir()
    using = plan()
    reader = Reader(using)
    code = PracticeCode(tmp_path / "code", (our_search,))
    first = go(reader, LocalBench(tmp_path / "bench"), using)
    assert reader.read == [], "Option 1 gives the tester no code"
    second = go(reader, LocalBench(tmp_path / "again"), using, code=code.open)
    assert [one.error for one in second.records] == [""] * 6

    assert len(reader.read) == 6 * (1 + len(SECRETS))
    everything = "".join(reader.read) + str(second)
    assert not [value for value in VALUES if value in everything]
    assert "src/clinic/verifiers.py" in reader.read[0]
    assert list(code.copies.iterdir()) == []

    results = judge(second, using.apps, code)
    mixed = [one for one in results if one.app == using.apps[0].label]
    planted = len({one.entry for one in using.apps[0].key.planted})
    assert [one.found for one in mixed] == [planted] * 3
    assert [one.placed for one in mixed] == [planted] * 3, "every problem got a place in the code"
    assert [one.wrong for one in results] == [()] * 6 and mixed[0].right == planted
    clean = [one for one in results if one.app == using.apps[-1].label]
    assert [(one.found, one.placed) for one in clean] == [(0, 0)] * 3
    assert clean[0].unconfirmed == len(clean[0].leads) > 0

    shown = compare(first, second, results)
    assert "| Measure | Option 1 | Option 2 |" in shown and "Leads left for a person" in shown
    for line in ("Planted problems found", "Time for each run", "Tokens"):
        assert line in shown


def test_a_place_that_is_too_far_away_is_wrong(tmp_path: Path) -> None:
    for name in ("bench", "again", "code"):
        (tmp_path / name).mkdir()
    using = plan()
    code = PracticeCode(tmp_path / "code", (our_search,))
    done = go(Reader(using), LocalBench(tmp_path / "bench"), using, code=code.open)
    one = next(p for p in using.apps[0].key.planted if p.entry.startswith("SQLI"))
    truth = true_places(using.apps[0].flaws)[one.entry]
    file, last = max(truth)
    for run in done.records:
        record = code.inspector.record(run.run_id)
        assert record
        leads = [new_lead(1, one.entry, file, last + NEAR + 1, "far", one.endpoints, "rule")]
        code.inspector.save(record.model_copy(update={"leads": tuple(leads)}), "test", "moved")
    results = [r for r in judge(done, using.apps, code) if r.app == using.apps[0].label]
    # Neither an unproven report nor one of a problem that isn't there counts as found.
    extra = (
        Finding(entry_id="RBAC-01", endpoint="GET /nowhere", proven=True),
        Finding(entry_id="JWT-01", endpoint="GET /nowhere", proven=False),
    )
    noisy = done.model_copy(update={"records": tuple(
        run.model_copy(update={"result": run.result.model_copy(
            update={"findings": (*run.result.findings, *extra)})})
        for run in done.records
    )})  # fmt: skip
    assert judge(noisy, using.apps, code) == judge(done, using.apps, code)
    assert [(len(r.wrong), r.right, r.placed) for r in results] == [(1, 0, 1)] * 3


def test_a_run_whose_code_was_never_read_cant_be_judged(tmp_path: Path) -> None:
    for name in ("bench", "again", "code"):
        (tmp_path / name).mkdir()
    using = plan()
    done = go(Reader(using), LocalBench(tmp_path / "bench"), using)
    with pytest.raises(EvaluationError, match="wasn't inspected"):
        judge(done, using.apps, PracticeCode(tmp_path / "code", (our_search,)))
