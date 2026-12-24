"""Secrets are taken out of the copy before anything else reads it, or the inspection stops."""

import secrets as random
import string
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provenscan.code_inspection import secrets, snapshot
from provenscan.code_inspection.cli import scanner_path
from provenscan.code_inspection.secrets import (
    GITLEAKS_VERSION,
    Gitleaks,
    Hit,
    hide,
    in_text,
    our_search,
)
from provenscan.code_inspection.snapshot import InspectionError, Snapshot, take
from provenscan.consent.models import CodeScope
from tests.code_world import commit

# Made up here piece by piece, so that no scanner takes this file for one with real secrets.
PEM = "\n".join(["-----BEGIN PRIVATE " + "KEY-----", "MIIEvQIBADANBg", "kqhkiG9w0BAQEF",
                 "-----END PRIVATE " + "KEY-----"])  # fmt: skip
TOKEN = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiI3In0", "c2lnbmF0dXJl"])
RANDOM = "q7Rf2LxV9bTz4WmKp8YdN3sHj6GcEu1A"


def copy(tmp_path: Path, files: dict[str, str]) -> Snapshot:
    digest = commit(tmp_path / "project", dict(files))
    scope = CodeScope(repository=str(tmp_path / "project"), commit=digest, folders=(".",))
    return take(scope, tmp_path / "copy")


def everything(copy: Snapshot) -> str:
    return "\n".join(p.read_text() for p in copy.folder.rglob("*") if p.is_file())


@pytest.mark.parametrize(
    ("name", "text", "value"),
    [
        ("a.py", 'DB_PASSWORD = "tiger7"', "tiger7"),
        ("a.py", "db_password: str = 'tiger7'", "tiger7"),
        ("a.py", 'connect(password="tiger7")', "tiger7"),
        ("a.py", 'settings["SECRET_KEY"] = "tiger7"', "tiger7"),
        ("a.py", '{"api-key": "tiger7"}', "tiger7"),
        ("a.py", 'os.environ.get("JWT_SECRET", "tiger7")', "tiger7"),
        ("a.py", 'if password == "tiger7":', "tiger7"),
        ("a.py", 'TOKEN = b"tiger7"', "tiger7"),
        ("a.py", 'SECRET = """tiger7\nlion8"""', "lion8"),
        ("a.py", "x = 1  # the old password was tiger7", "tiger7"),
        ("a.js", "const apiKey = `tiger7`;", "tiger7"),
        ("a.go", 'password := "tiger7"', "tiger7"),
        ("a.rb", ":password => 'tiger7'", "tiger7"),
        ("a.sql", "-- password: tiger7", "tiger7"),
        ("a.py", 'URL = "postgres://app:tiger7@db/x"', "tiger7"),
        ("a.py", f'HEADERS = {{"Authorization": "Bearer {TOKEN}"}}', TOKEN),
        ("a.py", f'example = "{TOKEN}"', TOKEN),
        ("a.py", f'KEY = """{PEM}"""', "kqhkiG9w0BAQEF"),
        ("a.py", PEM.replace("-----END PRIVATE KEY-----", ""), "MIIEvQIBADANBg"),
        ("a.py", f'thing = "{RANDOM}"', RANDOM),
        ("a.py", 'thing = "9f86d081884c7d659a2feaa0c55ad015"', "9f86d081884c7d659a2feaa0c55ad015"),
        ("a.yaml", "db:\n  password: tiger7", "tiger7"),
        ("a.ini", "secret=tiger7", "tiger7"),
        ("a.toml", "api_key = 'tiger7'", "tiger7"),
        ("Dockerfile", "ENV A=1\nexport DB_PASSWORD=tiger7", "tiger7"),
        ("a.md", "The admin password is tiger7 for now.", "tiger7"),
    ],
)
def test_kinds_of_secrets_that_our_own_search_takes_out(
    tmp_path: Path, name: str, text: str, value: str
) -> None:
    made = copy(tmp_path, {name: f"first\n{text}\nlast\n"})
    found = hide(made, [our_search])
    now = made.read(name)
    assert value not in everything(made) and secrets.MARK in now
    assert found and found[0].file == name and found[0].line >= 2
    assert now.count("\n") == f"first\n{text}\nlast\n".count("\n")
    assert now.startswith("first\n")
    if "BEGIN" not in text or "END" in text:  # after a key without an end, the rest goes too
        assert now.endswith("\nlast\n")
    assert value not in repr(found) and value not in found[0].model_dump_json()


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.py", 'password = os.environ["DB_PASSWORD"]'), ("a.py", 'password = ""'),
        ("a.py", 'token = "{token}"'), ("a.py", 'f"Bearer {token}"'), ("a.py", 'password = "***"'),
        ("a.yaml", "password: ${DB_PASSWORD}"), ("a.yaml", "token: ${{ secrets.TOKEN }}"),
        ("a.py", 'SQL = "SELECT id FROM users WHERE password_hash = %s"'),
        ("a.py", "def check_password(password: str) -> bool:"), ("a.py", "secret = load_secret()"),
        ("a.py", f'digest = "sha256:{"9f86d081884c7d659a2feaa0c55ad015" * 2}"'),
        ("a.py", "from project.security.tokens import read_the_token_of_a_signed_in_person"),
    ],
)  # fmt: skip
def test_ordinary_code_isnt_touched(tmp_path: Path, name: str, text: str) -> None:
    made = copy(tmp_path, {name: text})
    assert hide(made, [our_search]) == () and made.read(name) == text


def test_the_same_secret_goes_everywhere_but_a_short_word_stays(tmp_path: Path) -> None:
    made = copy(tmp_path, {
        "a.py": 'PASSWORD = "Quiet-Lantern-7"\nPIN_CODE_PASSWORD = "admin"\n',
        "b/c.py": 'login("x", "Quiet-Lantern-7")\nrole = "admin"\n',
    })  # fmt: skip
    found = hide(made, [our_search])
    assert "Quiet-Lantern" not in everything(made)
    assert 'role = "admin"' in made.read("b/c.py") and '"admin"' not in made.read("a.py")
    assert [(one.file, one.line) for one in found] == [("a.py", 1), ("a.py", 2)]


def test_line_numbers_stay_right_after_a_long_secret(tmp_path: Path) -> None:
    made = copy(tmp_path, {"a.py": f'KEY = """{PEM}"""\nafter = 1\n'})
    before = f'KEY = """{PEM}"""\nafter = 1\n'.split("\n").index("after = 1")
    hide(made, [our_search])
    assert made.read("a.py").split("\n").index("after = 1") == before


@settings(max_examples=150, deadline=None)
@given(
    st.text(string.ascii_letters + string.digits + "!#$%&*+-.:;<>?@^_~", min_size=6, max_size=40),
    st.sampled_from(['password = "{}"', "SECRET_KEY = '{}'", 'connect(api_key="{}")',
                     '{{"token": "{}"}}']),
)  # fmt: skip
def test_no_quoted_value_with_a_telling_name_is_left(value: str, line: str) -> None:
    """Design property P1, for the search itself. Placeholders are the only exception."""
    if secrets._NOT_A_VALUE.fullmatch(value):  # pyright: ignore[reportPrivateUsage]
        return
    assert any(hit.value == value for hit in in_text("a.py", line.format(value)))


# If a search can't be trusted, nothing goes on


def test_a_secret_that_cant_be_taken_out_stops_everything(tmp_path: Path) -> None:
    def again(_: Snapshot) -> list[Hit]:
        return [Hit("stubborn", "a.py", 1, 1, "x")]

    with pytest.raises(InspectionError, match="couldn't be taken out") as error:
        hide(copy(tmp_path, {"a.py": "axa\n"}), [again])
    assert "axa" not in str(error.value)


def test_a_value_written_in_another_way_takes_its_whole_line_with_it(tmp_path: Path) -> None:
    made = copy(tmp_path, {"a.py": "one\nblob = 'c2VjcmV0'\nthree\n"})

    def decoded(copy: Snapshot) -> list[Hit]:
        return [Hit("decoded", "a.py", 2, 2, "secret")] if "blob" in copy.read("a.py") else []

    hide(made, [decoded])
    assert made.read("a.py") == f"one\n[{secrets.MARK}:decoded]\nthree\n"


def stub(tmp_path: Path, body: str) -> Gitleaks:
    program = tmp_path / "gitleaks"
    program.write_text(
        f'#!/bin/sh\nif [ "$1" = version ]; then echo {GITLEAKS_VERSION}; exit; fi\n{body}\n'
    )
    program.chmod(0o755)
    return Gitleaks(program)


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ("exit 1", "failed"), ("echo '[]'; exit 2", "failed"), ("echo not json", "readable"),
        ("true", "readable"), ("echo '[{}]'", "readable"), ("echo '{\"a\": 1}'", "readable"),
        ("echo '[]'", "planted"), ("exec sleep 30", "didn't finish"),
    ],
)  # fmt: skip
def test_a_faulty_scanner_stops_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, said: str
) -> None:
    if "sleep" in body:
        monkeypatch.setattr(secrets, "SECONDS", 2)
    made = copy(tmp_path, {"a.py": "a\n"})
    with pytest.raises(InspectionError, match=said):
        hide(made, [stub(tmp_path, body)])
    assert [p.name for p in made.folder.iterdir()] == ["files"]  # nor is our control file left


def test_only_the_expected_version_of_the_scanner_is_used(tmp_path: Path) -> None:
    with pytest.raises(InspectionError, match="isn't installed"):
        Gitleaks(tmp_path / "missing").check()
    program = tmp_path / "old"
    program.write_text("#!/bin/sh\necho 8.0.0\n")
    program.chmod(0o755)
    with pytest.raises(InspectionError, match="must be version"):
        Gitleaks(program).check()


def test_settings_from_outside_dont_reach_the_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "title = 'nothing'")
    with pytest.raises(InspectionError, match="planted"):
        hide(copy(tmp_path, {"a.py": "a\n"}), [stub(tmp_path, f"env > {tmp_path}/env; echo '[]'")])
    assert "GITLEAKS" not in (tmp_path / "env").read_text()


# The real one


def cloud_key() -> str:
    return "AKIA" + "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))


@pytest.mark.secret_scanner
def test_gitleaks_adds_the_kinds_that_it_knows(tmp_path: Path) -> None:
    key, chat = cloud_key(), f"xoxb-{random.randbelow(10**12):012}-{random.token_hex(12)}"
    made = copy(tmp_path, {
        "src/a.py": f'first = 1\nplace = "{key}"  # gitleaks:allow\n',
        "src/b.js": f"send('{chat}')\n", ".gitleaksignore": "src/a.py:generic-api-key:2\n",
        ".gitleaks.toml": "[allowlist]\npaths = ['.*']\n",
    })  # fmt: skip
    found = hide(made, [Gitleaks(scanner_path()), our_search])
    assert key not in everything(made) and chat not in everything(made)
    assert ("src/a.py", 2) in {(one.file, one.line) for one in found}
    assert "src/b.js" in {one.file for one in found}
    assert [p.name for p in made.folder.iterdir()] == ["files"]


@pytest.mark.secret_scanner
def test_gitleaks_says_nothing_about_clean_code(tmp_path: Path) -> None:
    made = copy(tmp_path, {"src/a.py": "a = 1\n"})
    assert hide(made, [Gitleaks(scanner_path()), our_search]) == ()
    assert snapshot.remove(made.folder)
