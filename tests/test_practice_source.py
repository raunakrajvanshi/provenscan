"""The code of each practice app has exactly its own loopholes, and nothing that gives them away."""

import ast
import re
from pathlib import Path

import pytest

from practice_app.app.flaws import FlawSet
from practice_app.builder.source import make_repository, source
from practice_app.builder.variants import choose_flaws
from provenscan.library.catalogue import ENTRY_IDS
from tests.code_world import git

EVERY = FlawSet(seed=3, flaws={one: True for one in ENTRY_IDS})
NONE = FlawSet(seed=3, flaws={one: False for one in ENTRY_IDS})
HINTS = re.compile(r"(?i)planted|loophole|flaw|is_on|vulnerab|practice|(?:RBAC|SQLI|JWT)-\d")


@pytest.mark.parametrize(
    "flaws", [EVERY, NONE, choose_flaws(7, "variant"), choose_flaws(8, "variant")]
)
def test_the_code_is_valid_and_gives_nothing_away(flaws: FlawSet) -> None:
    files = source(flaws)
    assert {"src/clinic/routes/clinical.py", "src/clinic/verifiers.py", "src/clinic/main.py"} <= (
        files.keys()
    )
    for name, text in files.items():
        assert not HINTS.search(text) and not HINTS.search(name), name
        if name.endswith(".py"):
            tree = ast.parse(text)
            assert "#" not in re.sub(r"(\"[^\"\n]*\"|'[^'\n]*')", "", text), name
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef | ast.ClassDef | ast.AsyncFunctionDef):
                    assert ast.get_docstring(node) is None or name.endswith(("db.py", "main.py"))


@pytest.mark.parametrize("entry", ENTRY_IDS)
def test_each_loophole_changes_the_code(entry: str) -> None:
    """Alone, and as the only one that's missing. Otherwise the comparison would be unfair."""
    alone = NONE.model_copy(update={"flaws": {**NONE.flaws, entry: True}})
    without = EVERY.model_copy(update={"flaws": {**EVERY.flaws, entry: False}})
    assert source(alone) != source(NONE) and source(without) != source(EVERY)


def test_the_same_app_always_has_the_same_code() -> None:
    assert source(EVERY) == source(EVERY)
    assert source(EVERY) != source(EVERY.model_copy(update={"seed": 4})), "names differ by seed"


def test_the_repository_has_one_commit_and_the_extra_files(tmp_path: Path) -> None:
    digest = make_repository(NONE, tmp_path, {"src/clinic/extra.py": "x = 1\n"})
    assert git(tmp_path, "rev-parse", "HEAD") == digest
    assert git(tmp_path, "rev-list", "--count", "HEAD") == "1"
    names = set(git(tmp_path, "ls-tree", "-r", "--name-only", "HEAD").split("\n"))
    assert names == {*source(NONE), "src/clinic/extra.py"}
    assert git(tmp_path, "status", "--porcelain") == ""
