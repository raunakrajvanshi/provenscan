"""Checks that need no database or containers."""

import json
import re
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from practice_app.app import permissions, seed
from practice_app.app.flaws import ENTRY_IDS, FlawSet, dump_flaws, load_flaws
from practice_app.app.main import create_app
from practice_app.app.naming import FIELDS, PATHS, Naming
from practice_app.app.routes.accounts import MENU
from practice_app.app.settings import PublicInterfaceError, Settings, safe_bind_address
from practice_app.builder.variants import answer_key, build, choose_flaws
from practice_app.proofs.run import PROOFS

ROOT = Path(__file__).resolve().parents[1]


def test_catalogue_flaws_proofs_and_key_cover_the_same_23_entries() -> None:
    catalogue = (ROOT / ".kiro/steering/test-catalogue.md").read_text()
    listed = re.findall(r"^\| ((?:RBAC|SQLI|JWT)-\d\d) ", catalogue, re.M)
    key = [item["entry"] for item in answer_key(choose_flaws(0, "vulnerable"))]
    assert len(ENTRY_IDS) == 23
    assert listed == list(ENTRY_IDS) == list(PROOFS) == key


def test_unknown_entries_stop_the_build(tmp_path: Path) -> None:
    file = tmp_path / "flaws.yaml"
    file.write_text("seed: 1\nflaws: {JWT-99: on}\n")
    with pytest.raises(ValidationError, match="JWT-99"):
        load_flaws(file)


def test_flaw_file_round_trip_and_on_off_words(tmp_path: Path) -> None:
    file = tmp_path / "flaws.yaml"
    original = choose_flaws(41, "variant")
    file.write_text(dump_flaws(original))
    assert load_flaws(file) == original
    file.write_text("flaws: {RBAC-01: on, JWT-02: off}\n")
    assert load_flaws(file).active == ["RBAC-01"]


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "8.8.8.8", "no-such-host.invalid"])
def test_public_or_unknown_interfaces_are_refused(host: str) -> None:
    with pytest.raises(PublicInterfaceError):
        safe_bind_address(host)


@pytest.mark.parametrize("host", ["127.0.0.1", "10.1.2.3", "172.18.0.4", "192.168.1.9"])
def test_private_interfaces_are_accepted(host: str) -> None:
    assert safe_bind_address(host) == host


def test_names_never_collide() -> None:
    for table in (PATHS, FIELDS):
        names = [name for options in table.values() for name in options]
        assert len(names) == len(set(names))


def test_variants_differ_in_names_and_mix_but_repeat_for_a_seed() -> None:
    variants = [choose_flaws(s, "variant") for s in range(1, 9)]
    shapes = {json.dumps([v.flaws, [Naming(v.seed).path(k) for k in PATHS]]) for v in variants}
    assert len(shapes) == len(variants)
    assert choose_flaws(3, "variant") == choose_flaws(3, "variant")
    for v in variants:
        for area in ("RBAC", "SQLI", "JWT"):
            states = {v.is_on(e) for e in ENTRY_IDS if e.startswith(area)}
            assert states == {True, False}
    fields = {Naming(s).field("reference") for s in range(1, 9)}
    assert len(fields) > 1


def test_every_record_has_a_unique_canary_and_enough_people() -> None:
    tables = seed.rows(7)
    canaries = [row[-1] for _, table_rows in tables.values() for row in table_rows]
    assert all(columns.endswith("reference") for columns, _ in tables.values())
    assert all(str(c).startswith("REF-") for c in canaries)
    assert len(canaries) == len(set(canaries))
    people = seed.accounts(7)
    assert {a.role for a in people} == set(permissions.ROLES)
    for clinic in (1, 2):
        assert sum(a.role == "patient" and a.clinic_id == clinic for a in people) >= 2


def test_permission_table_states_every_role_for_every_action() -> None:
    rules = list(permissions.full_table())
    assert len(rules) == len(permissions.GRANTS) * len(permissions.ROLES)
    assert any(not rule["allow"] for rule in rules)


@pytest.mark.parametrize("profile", ["vulnerable", "repaired"])
def test_api_file_gives_no_hints(profile: str) -> None:
    flaws = FlawSet(flaws=dict.fromkeys(ENTRY_IDS, profile == "vulnerable"))
    text = json.dumps(create_app(Settings(dsn="", flaws=flaws)).openapi()).lower()
    for hint in ("flaw", "vulnerab", "inject", "rbac", "sqli", "jwt-", "planted", "national_id"):
        assert hint not in text


def test_api_file_is_the_same_for_vulnerable_and_repaired_apps(tmp_path: Path) -> None:
    packs = [build(5, p, root=tmp_path, image=False) for p in ("vulnerable", "repaired")]
    first, second = [(p.tester_pack / "openapi.json").read_text() for p in packs]
    assert first == second


def test_tester_pack_holds_no_private_material(tmp_path: Path) -> None:
    result = build(41, "variant", root=tmp_path, image=False)
    pack = "".join(f.read_text() for f in result.tester_pack.iterdir())
    assert sorted(f.name for f in result.tester_pack.iterdir()) == [
        "accounts.yaml", "openapi.json", "permissions.yaml", "records.yaml",
    ]  # fmt: skip
    assert not result.answer_key.is_relative_to(result.tester_pack)
    assert not any(entry in pack for entry in ENTRY_IDS)
    assert not any(a.password in pack for a in seed.accounts(41))
    assert "variant" not in result.tester_pack.name


def test_the_shared_records_belong_to_whom_they_say() -> None:
    tables = seed.rows(41)
    for name, key, clinic, patient in seed.shared_records():
        [row] = [row for row in tables[name][1] if row[0] == key]
        assert row[1] == clinic and patient == (row[0] if name == "patients" else row[2])


def test_the_two_admin_pages_differ_on_the_home_screen() -> None:
    """RBAC-02 and RBAC-04 are told apart by the menu: only a hidden action is RBAC-04."""
    assert "exports" in MENU and "audit" not in MENU


def test_answer_key_matches_the_flaws_and_the_api(tmp_path: Path) -> None:
    result = build(41, "variant", root=tmp_path, image=False)
    key = json.loads(result.answer_key.read_text())
    assert [item["entry"] for item in key] == choose_flaws(41, "variant").active
    paths = json.loads((result.tester_pack / "openapi.json").read_text())["paths"]
    for item in key:
        assert item["roles"] and item["proof"]
        for endpoint in item["endpoints"]:
            method, path = endpoint.split(" ")
            assert method.lower() in paths[path], endpoint


def test_containers_are_isolated_by_configuration() -> None:
    compose = yaml.safe_load((ROOT / "practice_app/compose.yaml").read_text())
    assert compose["networks"] == {"target-net": {"internal": True}}
    for service in compose["services"].values():
        assert "ports" not in service and "network_mode" not in service
        assert service["networks"] == ["target-net"]
    app = compose["services"]["app"]
    assert "volumes" not in app
