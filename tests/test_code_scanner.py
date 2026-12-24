"""The fixed rules point at the right places, and the project can't switch them off."""

from collections import defaultdict
from pathlib import Path
from textwrap import dedent

import pytest

from provenscan.code_inspection import scanner
from provenscan.code_inspection.leads import Lead, from_rules
from provenscan.code_inspection.routes import Pages
from provenscan.code_inspection.scanner import Scan, Spot, scan
from provenscan.code_inspection.snapshot import InspectionError, Snapshot, take
from provenscan.consent.models import CodeScope
from provenscan.library.catalogue import ENTRY_IDS
from tests.code_world import commit

# What a rule should find is marked with the ID of the test. Everything else must stay quiet.
BAD = {
    "sql.py": """
        @app.get("/a")
        def by_text(q: str):
            return db.execute("SELECT id FROM notes WHERE id = '" + q + "'")  # SQLI-01


        @app.get("/b")
        def like(q: str):
            query = "SELECT id FROM notes WHERE title LIKE '%%%s%%'" % q  # SQLI-04
            return db.execute(query)  # SQLI-04


        @app.post("/sign-in")
        def sign_in(name: str, password: str):
            return db.fetch_one(
                "SELECT id FROM users WHERE n = '{}' AND p = '{}'".format(name, password)  # SQLI-05
            )


        @app.get("/c")
        def ordered(sort: str):
            return db.execute(f"SELECT id FROM notes ORDER BY {sort}")  # SQLI-06


        @app.route("/d")
        def flask_page():
            name = request.args["name"]
            return db.execute(f"SELECT id FROM notes WHERE id = {name}")  # SQLI-01


        @app.get("/e")
        def half_safe(q: str):
            return db.execute(select(Note).where(text(f"title = '{q}'")))  # SQLI-01


        @app.get("/f")
        def joined(q: str):
            return db.execute(" ".join(["SELECT id FROM notes WHERE id =", q]))  # SQLI-01


        def nightly(row):
            db.execute(f"SELECT id FROM notes WHERE owner = '{row.name}'")  # SQLI-07
    """,
    "tokens.py": """
        import jwt


        def check(token: str):
            header = jwt.get_unverified_header(token)
            if header["alg"] == "none":  # JWT-01
                return {}
            if header["alg"] == "HS256":  # JWT-02
                return jwt.decode(token, PUBLIC, algorithms=["HS256"])
            if header.get("jku"):  # JWT-05
                return fetch(header)
            key = open("/keys/" + header["kid"]).read()  # JWT-05
            return jwt.decode(token, key, algorithms=[header["alg"]])  # JWT-02


        def quick(token: str):
            return jwt.decode(token, options={"verify_signature": False})  # JWT-03


        def lazy(token: str):
            return jwt.decode(token, KEY, algorithms=OURS, options={"verify_exp": False})  # JWT-06


        def anybody(token: str):
            return jwt.decode(token, KEY, algorithms=OURS, options={"verify_aud": False})  # JWT-08


        SIGNING_KEY = "harbour"  # JWT-04
        reader = Reader(check_revoked=False)  # JWT-07
    """,
    "roles.py": """
        @app.get("/notes/{note_id}")
        def one_note(note_id: int, me: User):  # RBAC-01
            return db.one("SELECT id FROM notes WHERE id = %s", note_id)


        @app.delete("/notes/{note_id}")
        def drop_note(note_id: int, me: User):  # RBAC-05
            db.run("DELETE FROM notes WHERE id = %s", note_id)


        @app.get("/reports")
        def reports(me: User):
            if me.role != "guest":  # RBAC-02
                access.allow(me, "reports")
            return db.all("SELECT id FROM reports")


        @app.patch("/me")
        def change_me(body: Person, me: User):
            fields = ["name", "role"]  # RBAC-03
            return save(me, fields, body)


        @app.get("/people/{person_id}")
        def person(person_id: int, me: User):
            access.allow(me, "people", person_id)
            return db.one("SELECT * FROM people WHERE id = %s", person_id)  # RBAC-07


        def is_admin(claims):
            return claims["role"] == "admin"  # RBAC-08


        def with_check(me, note_id):
            return access.allow(me, "notes", row=None)  # RBAC-06
    """,
}
GOOD = {
    "sql.py": """
        @app.get("/a")
        def safe(q: str, page: str, sort: str):
            db.execute("SELECT id FROM notes WHERE title LIKE %s", (f"%{q}%",))
            db.execute(f"SELECT id FROM notes WHERE id = {int(page)}")
            db.execute("SELECT id FROM notes " + "ORDER BY id")
            column = {"date": "created", "name": "title"}.get(sort, "id")
            print(f"asked for {q}")
            return db.execute(select(Note).where(Note.title == q).order_by(column))
    """,
    "tokens.py": """
        import jwt


        def check(token: str):
            header = jwt.get_unverified_header(token)
            if header["alg"] == "none":
                raise ValueError("unsigned")
            key = KEYS[header["kid"]]
            return jwt.decode(token, key, algorithms=["RS256"], audience="us", issuer="them")


        SIGNING_KEY = os.environ["SIGNING_KEY"]
        TOKEN_MINUTES = "15"
    """,
    "roles.py": """
        @app.get("/notes/{note_id}")
        def one_note(note_id: int, me: User):
            note = db.one("SELECT id, title FROM notes WHERE id = %s", note_id)
            access.allow(me, "notes", note)
            return note


        @app.delete("/notes/{note_id}")
        def drop_note(note_id: int, me: User):
            require_owner(me, note_id)
            db.run("DELETE FROM notes WHERE id = %s", note_id)


        @app.patch("/me")
        def change_me(body: Person, me: User):
            fields = ["name", "phone"]
            return save(me, fields, body)


        def is_admin(me):
            return people.role_of(me.id) == "admin"
    """,
}


def copy(folder: Path, files: dict[str, str]) -> Snapshot:
    digest = commit(folder / "project", {k: dedent(v).lstrip() for k, v in files.items()})
    scope = CodeScope(repository=str(folder / "project"), commit=digest, folders=(".",))
    return take(scope, folder / "copy")


def leads(made: Snapshot) -> tuple[Scan, list[Lead]]:
    found = scan(made)
    return found, from_rules(made, found.spots, Pages(made))


def test_bad_places_are_found_and_good_ones_stay_quiet(tmp_path: Path) -> None:
    files = {f"bad/{k}": v for k, v in BAD.items()} | {f"good/{k}": v for k, v in GOOD.items()}
    made = copy(tmp_path, files)
    _, found = leads(made)
    places = defaultdict[tuple[str, int], set[str]](set)
    for one in found:
        places[one.file, one.line].add(one.entry_id)
    expected = {
        (name, number): line.rpartition("# ")[2]
        for name in sorted(made.files)
        for number, line in enumerate(made.read(name).split("\n"), 1)
        if line.rpartition("# ")[2] in ENTRY_IDS
    }
    missed = {place: entry for place, entry in expected.items() if entry not in places[place]}
    extra = {
        place: entries for place, entries in places.items() if entries and place not in expected
    }
    assert missed == {} and extra == {}
    # Between them, the rules cover every test of the library that code can show.
    assert {*expected.values()} >= {
        "SQLI-01", "SQLI-04", "SQLI-05", "SQLI-06", "SQLI-07",
        *(f"JWT-0{n}" for n in range(1, 9)), *(f"RBAC-0{n}" for n in (1, 2, 3, 5, 6, 7, 8)),
    }  # fmt: skip


def test_the_project_cant_switch_the_scanner_off(tmp_path: Path) -> None:
    bad = """
        @app.get("/a")
        def by_text(q: str):  # nosemgrep
            return db.execute("SELECT id FROM notes WHERE id = " + q)  # nosemgrep
    """
    # Our own copies lie in a folder that git ignores, and the scanner must look there anyway.
    (tmp_path / ".gitignore").write_text("*\n")
    commit(tmp_path, {"kept.txt": "x"})
    made = copy(tmp_path, {
        "tests/a.py": bad, "node_modules/x/a.py": bad, "src/a.min.py": bad, ".hidden/a.py": bad,
        ".semgrepignore": "*\n", ".gitignore": "*\n", ".semgrep.yml": "rules: []\n",
        ".semgrep/settings.yml": "x: 1\n",
    })  # fmt: skip
    found, _ = leads(made)
    assert {one.file for one in found.spots} == {
        "tests/a.py", "node_modules/x/a.py", "src/a.min.py", ".hidden/a.py",
    }  # fmt: skip


def test_two_rules_about_one_line_make_one_lead(tmp_path: Path) -> None:
    made = copy(tmp_path, {"a.py": "db.execute('SELECT id FROM notes WHERE id = ' + q)\n"})
    both = [
        Spot(rule, entry, (), "a.py", 1, 1, "Joined.")
        for rule, entry in (("sql-from-elsewhere", "SQLI-07"), ("sql-from-request", "SQLI-01"))
    ]
    [one] = from_rules(made, both, Pages(made))
    assert one.entry_id == "SQLI-01"
    [alone] = from_rules(made, both[:1], Pages(made))
    assert alone.entry_id == "SQLI-07"


def test_what_wasnt_read_is_said(tmp_path: Path) -> None:
    made = copy(tmp_path, {
        "a.py": "a = 1\n", "broken.py": "def broken(:\n    x = = 1\n", "b.ts": "let b = 1\n",
        "c.ts": "let c = 1\n", "d.go": "package d\n", "read.md": "text\n",
    })  # fmt: skip
    assert scan(made).not_inspected == (
        "Go: 1 file", "TypeScript: 2 files", "broken.py: the scanner couldn't read all of it",
    )  # fmt: skip


def test_without_python_the_scanner_isnt_even_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scanner, "program", lambda: tmp_path / "missing")
    assert scan(copy(tmp_path, {"d.go": "package d\n"})) == Scan((), ("Go: 1 file",))


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ("exit 2", "didn't finish"), ("echo '{}'; exit 2", "failed"), ("echo no", "didn't finish"),
        ("exec sleep 30", "didn't finish"), (None, "didn't finish"),
        ("""echo '{"paths": {"scanned": []}, "results": [], "errors": [{"message": "x"}]}'""",
         "fault"),
    ],
)  # fmt: skip
def test_a_faulty_scan_stops_the_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str | None, said: str
) -> None:
    program = tmp_path / "semgrep"
    if body is not None:
        program.write_text(f"#!/bin/sh\n{body}\n")
        program.chmod(0o755)
    if body and "sleep" in body:
        monkeypatch.setattr(scanner, "SECONDS", 1)
    monkeypatch.setattr(scanner, "program", lambda: program)
    with pytest.raises(InspectionError, match=said):
        scan(copy(tmp_path, {"a.py": "a = 1\n"}))


def test_a_file_that_the_scanner_skipped_isnt_called_inspected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = tmp_path / "semgrep"
    program.write_text(
        """#!/bin/sh\necho '{"paths": {"scanned": []}, "results": [], "errors": []}'\n"""
    )
    program.chmod(0o755)
    monkeypatch.setattr(scanner, "program", lambda: program)
    assert scan(copy(tmp_path, {"a.py": "a = 1\n"})).not_inspected == (
        "a.py: the scanner couldn't read all of it",
    )


def test_every_rule_names_a_test_of_the_library_and_says_why() -> None:
    import yaml

    rules = [
        r for f in scanner.RULES.glob("*.yaml") for r in yaml.safe_load(f.read_text())["rules"]
    ]
    for rule in rules:
        named = {rule["metadata"]["entry"], *rule["metadata"].get("also", ())}
        assert named <= set(ENTRY_IDS) and rule["message"].strip().endswith(".")
        assert rule["languages"] == ["python"]
    assert len({rule["id"] for rule in rules}) == len(rules)
