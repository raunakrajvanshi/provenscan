"""The three sets of apps: separate, balanced and with repaired apps in each."""

import json
import re
from dataclasses import replace

import pytest
from pydantic import ValidationError

from practice_app.app.flaws import ENTRY_IDS
from practice_app.app.naming import PATHS, Naming
from practice_app.builder.variants import answer_key
from provenscan.evaluation.apps import OpenSet, Seeds, app_version, is_balanced, load, open_seeds

NAMES: tuple[OpenSet, ...] = ("development", "validation")
SEEDS = {name: open_seeds(name) for name in NAMES}


def test_the_sets_have_the_planned_sizes_and_share_nothing() -> None:
    sizes = {name: (len(s.mixed), len(s.repaired)) for name, s in SEEDS.items()}
    assert sizes == {"development": (6, 2), "validation": (4, 2)}
    seeds = [seed for s in SEEDS.values() for seed in s.everything]
    assert len(set(seeds)) == len(seeds) and not set(seeds) & {0, 41}
    assert SEEDS["development"].id != SEEDS["validation"].id


@pytest.mark.parametrize("name", NAMES)
def test_every_test_can_be_passed_and_failed_in_each_set(name: OpenSet) -> None:
    assert is_balanced(SEEDS[name].mixed)
    apps = load(name, SEEDS[name])
    planted = [{p.entry for p in app.key.planted} for app in apps if not app.repaired]
    for entry in ENTRY_IDS:
        assert {entry in answers for answers in planted} == {True, False}


@pytest.mark.parametrize("name", NAMES)
def test_every_set_has_repaired_apps_without_answers(name: OpenSet) -> None:
    repaired = [app for app in load(name, SEEDS[name]) if app.repaired]
    assert len(repaired) == 2 and all(app.key.planted == () for app in repaired)


def test_a_set_must_have_repaired_apps() -> None:
    with pytest.raises(ValidationError):
        Seeds(mixed=(1, 2), repaired=())


def test_no_two_apps_look_the_same() -> None:
    names = [Naming(seed) for s in SEEDS.values() for seed in s.everything]
    assert len({tuple(n.path(key) for key in PATHS) for n in names}) == len(names)


def test_the_key_matches_the_practice_app() -> None:
    for app in load("validation", SEEDS["validation"]):
        listed = [(item["entry"], tuple(item["endpoints"])) for item in answer_key(app.flaws)]
        assert [(p.entry, p.endpoints) for p in app.key.planted] == listed
        assert all(e in app.key.routes for p in app.key.planted for e in p.endpoints)


def test_the_tester_learns_nothing_from_its_pack() -> None:
    for app in load("development", SEEDS["development"]):
        seen = json.dumps(app.pack.model_dump())
        assert str(app.flaws.seed) not in seen and "repaired" not in seen
        assert not any(entry in seen for entry in ENTRY_IDS)
        plain = repr(replace(app, code=""))  # a random code can contain any digits by chance
        assert str(app.flaws.seed) not in plain and "RBAC" not in plain


def test_the_name_that_the_tester_sees_is_random_each_time() -> None:
    codes = [app.code for _ in range(2) for app in load("development", SEEDS["development"])]
    assert len(set(codes)) == len(codes) == 16
    assert all(re.fullmatch("[0-9a-f]{8}", code) for code in codes)


def test_versions_change_with_the_flaws() -> None:
    apps = load("development", SEEDS["development"])
    assert len({app_version(app) for app in apps}) == len(apps)
