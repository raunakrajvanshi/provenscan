"""The final exam's apps stay secret, and its uses are counted."""

import ast
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from provenscan.evaluation.apps import EvaluationError, is_balanced
from provenscan.evaluation.holdout import MOST_USES, Decision, Holdout

SOURCE = Path(__file__).parent.parent / "src/provenscan"
MAY_SEE_ANSWERS = {"evaluation"}


def decision(*, passed: bool = True) -> Decision:
    return Decision(at=datetime.now(UTC), by="Pat Lead", runner="r", passed=passed, reasons=())


@pytest.fixture
def holdout(tmp_path: Path) -> Holdout:
    made = Holdout(tmp_path / "store/holdout.sealed", tmp_path / "keys/holdout.key")
    made.create("Pat Lead")
    return made


def test_the_set_is_balanced_random_and_the_planned_size(holdout: Holdout, tmp_path: Path) -> None:
    apps = holdout.apps()
    assert [app.repaired for app in apps] == [False] * 4 + [True] * 2
    assert is_balanced(tuple(app.flaws.seed for app in apps if not app.repaired))
    other = Holdout(tmp_path / "other.sealed", tmp_path / "other.key")
    other.create("Pat Lead")
    seeds = {app.flaws.seed for app in (*apps, *other.apps())}
    assert len(seeds) == 12 and min(seeds) >= 2**59


def test_nothing_can_be_read_without_the_key(holdout: Holdout, tmp_path: Path) -> None:
    seeds = [app.flaws.seed for app in holdout.apps()]
    holdout.record(decision(), {"found": 9}, {"missed": ["JWT-02"]})
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert len(files) == 2 and all(path.stat().st_mode & 0o077 == 0 for path in files)
    sealed = (tmp_path / "store/holdout.sealed").read_bytes()
    assert not any(str(seed).encode() in sealed for seed in seeds)
    assert not any(word in sealed for word in (b"JWT", b"seed", b"missed", b"Pat"))
    (tmp_path / "keys/holdout.key").unlink()
    with pytest.raises(EvaluationError, match="key is missing"):
        holdout.apps()


def test_an_altered_file_is_refused(holdout: Holdout, tmp_path: Path) -> None:
    path = tmp_path / "store/holdout.sealed"
    data = bytearray(path.read_bytes())
    data[40] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(EvaluationError, match="altered"):
        _ = holdout.decisions


def test_ten_decisions_flag_the_set_for_replacement(holdout: Holdout) -> None:
    assert MOST_USES == 10
    for n in range(10):
        assert len(holdout.decisions) == n and not holdout.needs_replacing
        holdout.record(decision(passed=n % 2 == 0), {}, None)
    assert holdout.needs_replacing
    old = holdout.id
    with pytest.raises(EvaluationError, match="already"):
        holdout.create("Pat Lead")
    holdout.create("Pat Lead", replace=True)
    assert holdout.id != old and not holdout.needs_replacing and holdout.current is None


def test_only_a_version_that_passed_becomes_current(holdout: Holdout) -> None:
    holdout.record(decision(), {"version": 1}, None)
    holdout.record(decision(passed=False), {"version": 2}, None)
    assert holdout.current == {"version": 1} and len(holdout.decisions) == 2


def test_missing_sets_and_names_are_refused(tmp_path: Path) -> None:
    missing = Holdout(tmp_path / "a", tmp_path / "b")
    with pytest.raises(EvaluationError, match="create one"):
        missing.apps()
    with pytest.raises(EvaluationError, match="name"):
        missing.create(" ")


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found |= {name.name for name in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found |= {node.module} | {f"{node.module}.{name.name}" for name in node.names}
    return found


def test_no_other_module_can_reach_the_answers() -> None:
    """This also covers the tester and the learning module, once they exist."""
    checked = 0
    for path in SOURCE.rglob("*.py"):
        place = path.relative_to(SOURCE)
        if place.parts[0] in MAY_SEE_ANSWERS or str(place) == "cli.py":
            continue
        checked += 1
        for name in _imports(path):
            assert not name.startswith(("provenscan.evaluation", "practice_app")), place
        text = path.read_text()
        assert "evaluation_store" not in text and "holdout" not in text.lower(), place
    assert checked > 20


def test_the_testers_container_has_no_answers() -> None:
    deploy = SOURCE.parent.parent / "deploy"
    assert "practice_app/app" not in (deploy / "Dockerfile").read_text()
    agent = (
        (deploy / "compose.yaml").read_text().split("\n  agent:\n")[1].split("\n  gateway:\n")[0]
    )
    assert "volumes" not in agent and "evaluation" not in json.dumps(agent)
