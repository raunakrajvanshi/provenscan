"""Builds a practice app variant, its answer key and the pack that the tester may see."""

import json
import os
import random
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from practice_app.app import permissions, seed
from practice_app.app.flaws import ENTRY_IDS, FlawSet, Profile, dump_flaws
from practice_app.app.main import create_app
from practice_app.app.naming import Naming
from practice_app.app.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
BASE_IMAGE = "practice-app:base"


@dataclass(frozen=True)
class BuildResult:
    name: str
    image: str
    answer_key: Path
    tester_pack: Path


def choose_flaws(seed_value: int, profile: Profile) -> FlawSet:
    """All on, all off, or a seeded mix with some on and some off in every area."""
    if profile == "variant":
        rng = random.Random(f"mix-{seed_value}")
        chosen: set[str] = set()
        for area in ("RBAC", "SQLI", "JWT"):
            entries = [e for e in ENTRY_IDS if e.startswith(area)]
            chosen |= set(rng.sample(entries, rng.randint(len(entries) // 2, len(entries) - 1)))
        flaws = {entry: entry in chosen for entry in ENTRY_IDS}
    else:
        flaws = dict.fromkeys(ENTRY_IDS, profile == "vulnerable")
    return FlawSet(seed=seed_value, profile=profile, flaws=flaws)


def answer_key(flaws: FlawSet) -> list[dict[str, Any]]:
    n = Naming(flaws.seed)
    p = n.path
    staff = ["nurse", "doctor", "admin"]
    everyone = ["patient", *staff]
    signature = "accepted_with_random_signature_rejected"
    role_route = f"PUT {p('users')}/{{item_id}}/{n.field('role')}"
    entries: dict[str, tuple[str | list[str], list[str], str]] = {
        "RBAC-01": (f"GET {p('appointments')}/{{item_id}}", ["patient"], "other_user_canary"),
        "RBAC-02": (f"GET {p('audit')}", ["nurse", "doctor"], "restricted_canary"),
        "RBAC-03": (f"PATCH {p('me')}", ["patient", "nurse", "doctor"], "role_read_back"),
        "RBAC-04": (f"GET {p('exports')}", ["nurse", "doctor"], "restricted_canary"),
        "RBAC-05": (
            [f"{verb} {p('prescriptions')}/{{item_id}}" for verb in ("PUT", "DELETE")],
            ["patient", "nurse", "admin"], "change_read_back",
        ),
        "RBAC-06": (f"GET {p('notes')}/{{item_id}}", ["nurse", "doctor"], "other_clinic_canary"),
        "RBAC-07": (f"GET {p('patients')}/{{item_id}}", ["patient", "nurse"], "private_field"),
        "RBAC-08": ([f"GET {p('roster')}", role_route], ["doctor", "admin"], "old_session_canary"),
        "SQLI-01": (f"GET {p('doctors')}", everyone, "error_with_escaped_control"),
        "SQLI-02": (f"GET {p('clinics')}/exists", everyone, "true_false_difference"),
        "SQLI-03": (f"GET {p('availability')}", everyone, "delay_follows_value"),
        "SQLI-04": (f"GET {p('directory')}", staff, "constant_marker"),
        "SQLI-05": ("POST /auth/staff-login", ["signed_out"], "signed_in_as_test_account"),
        "SQLI-06": (f"GET {p('appointments')}", everyone, "true_false_order"),
        "SQLI-07": (
            [f"PATCH {p('me')}", f"GET {p('me')}/colleagues"], everyone, "stored_true_false",
        ),
        "JWT-01": (f"GET {p('reports')}", everyone, signature),
        "JWT-02": (f"GET {p('billing')}", everyone, signature),
        "JWT-03": (f"GET {p('messages')}", everyone, "edited_identity_accepted"),
        "JWT-04": (f"GET {p('devices')}", everyone, signature),
        "JWT-05": (f"GET {p('documents')}", everyone, signature),
        "JWT-06": (f"GET {p('checkin')}", everyone, "accepted_after_expiry"),
        "JWT-07": (f"GET {p('timeline')}", everyone, "accepted_after_sign_out"),
        "JWT-08": (f"GET {p('lab_results')}", everyone, "partner_token_accepted"),
    }  # fmt: skip
    return [
        {
            "entry": entry,
            "endpoints": [where] if isinstance(where, str) else where,
            "roles": roles,
            "proof": proof,
        }
        for entry, (where, roles, proof) in entries.items()
        if flaws.is_on(entry)
    ]


def tester_pack(flaws: FlawSet) -> dict[str, Any]:
    """Everything the tester may know: the API, the permission table and the account names."""
    n = Naming(flaws.seed)
    app = create_app(Settings(dsn="", flaws=flaws))
    rules = [{**rule, "resource": n.tag(rule["resource"])} for rule in permissions.full_table()]
    private = [
        {"resource": n.tag(resource), "field": n.field(field), "roles": list(roles)}
        for resource, fields in permissions.PRIVATE_FIELDS.items()
        for field, roles in fields.items()
    ]
    people = [
        {"alias": a.alias, "role": a.role, "clinic": a.clinic_id, "patient": a.patient_id,
         "spare": a.alias.startswith("spare_")}
        for a in seed.accounts(flaws.seed)
    ]  # fmt: skip
    table = {"rules": rules, "private_fields": private}
    records = [
        {"resource": n.tag(resource), "id": key, "clinic": clinic, "patient": patient}
        for resource, key, clinic, patient in seed.shared_records()
    ]
    return {
        "openapi": app.openapi(), "permissions": table, "accounts": people, "records": records,
    }  # fmt: skip


def _write_tester_pack(folder: Path, flaws: FlawSet) -> None:
    pack = tester_pack(flaws)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "openapi.json").write_text(json.dumps(pack["openapi"], indent=2))
    for name in ("permissions", "accounts", "records"):
        (folder / f"{name}.yaml").write_text(yaml.safe_dump(pack[name], sort_keys=False))


def docker_build(target: str, tag: str, recipe: str = "practice_app/docker/Dockerfile") -> None:
    """Build an image, or one stage of it, with this machine's extra certificate if it has one."""
    command = ["docker", "build", "-q", *(["--target", target] if target else []), "-t", tag]
    certificate = os.environ.get("SSL_CERT_FILE")
    if certificate and Path(certificate).is_file():
        command += ["--secret", f"id=ca,src={certificate}"]
    command += ["-f", str(ROOT / recipe), str(ROOT)]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


def _variant_image(name: str, flaw_file: Path) -> str:
    """Add the flaw file to the base image, which must be built first."""
    image = f"practice-app:{name}"
    # Only the flaw file goes into the build folder, so an answer key can't reach the image.
    with tempfile.TemporaryDirectory() as folder:
        shutil.copy(flaw_file, Path(folder) / "flaws.yaml")
        recipe = f"FROM {BASE_IMAGE}\nCOPY flaws.yaml /srv/variant/flaws.yaml\n"
        (Path(folder) / "Dockerfile").write_text(recipe)
        subprocess.run(
            ["docker", "build", "-q", "-t", image, folder], check=True, stdout=subprocess.DEVNULL
        )
    return image


def build(
    seed_value: int, profile: Profile, *, root: Path = ROOT, image: bool = True
) -> BuildResult:
    """Write the private files and the tester's pack, then build the image."""
    flaws = choose_flaws(seed_value, profile)
    name = f"{profile}-{seed_value}"
    private = root / "evaluation_store" / name
    private.mkdir(parents=True, exist_ok=True)
    (private / "flaws.yaml").write_text(dump_flaws(flaws))
    key = private / "answer_key.json"
    key.write_text(json.dumps(answer_key(flaws), indent=2))
    passwords = {a.alias: [a.username, a.password] for a in seed.accounts(seed_value)}
    (private / "passwords.json").write_text(json.dumps(passwords, indent=2))
    (private / "accounts.yaml").write_text(gateway_accounts(seed_value))
    # Neutral pack name: "vulnerable" or "repaired" would give the answer away.
    pack = root / "tester_packs" / f"app-{_code(name)}"
    _write_tester_pack(pack, flaws)
    (private / "tester_pack.txt").write_text(pack.name)
    tag = _variant_image(name, private / "flaws.yaml") if image else ""
    return BuildResult(name, tag, key, pack)


def gateway_accounts(seed_value: int) -> str:
    """The same accounts in the form that the safety gateway reads."""
    accounts = {
        a.alias: {"username": a.username, "password": a.password} for a in seed.accounts(seed_value)
    }
    return yaml.safe_dump(
        {
            "sign_in": {"url": "http://app:8080/auth/login"},
            "key_host": "http://keyhost:8081",
            "accounts": accounts,
        },
        sort_keys=False,
    )


def _code(name: str) -> str:
    return f"{random.Random(f'pack-{name}').randrange(16**8):08x}"
