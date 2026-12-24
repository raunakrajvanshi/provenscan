"""The code commands, and the download of the search for secrets."""

import hashlib
import io
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.code_inspection import cli, tool
from provenscan.code_inspection.secrets import GITLEAKS_VERSION
from provenscan.code_inspection.snapshot import InspectionError
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from tests.code_world import PAGE, CodeWorld

SECRET = "Quiet-Lantern-77"
STUB = f"""#!/bin/sh
if [ "$1" = version ]; then echo {GITLEAKS_VERSION}; exit; fi
printf '[{{"File": "%s/control/planted.py", "StartLine": 1, "EndLine": 1, "RuleID": "x",' "$2"
printf '"Secret": "%s"}}]' "$(sed -E 's/.*"(.*)"/\\1/' "$2/control/planted.py")"
"""


def program(path: Path) -> Path:
    """It finds the planted control and nothing else, which is all that these tests need."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(STUB)
    path.chmod(0o755)
    return path


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CodeWorld:
    now = datetime.now(UTC)
    files: dict[str, str | bytes] = {
        "src/app.py": PAGE, "src/mail.py": f'PASSWORD = "{SECRET}"\n', "src/x\x1b[2J.ts": "x\n",
    }  # fmt: skip
    made = CodeWorld(tmp_path, files, approve=False)
    made.now = now
    made.consent_id = made.permission(starts_at=now - timedelta(hours=1),
                                      ends_at=now + timedelta(days=1))  # fmt: skip
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path / "data"))
    monkeypatch.setenv("PROVENSCAN_CONSENT_DB", str(tmp_path / "consent.db"))
    monkeypatch.setenv("PROVENSCAN_GITLEAKS", str(program(tmp_path / "tools/gitleaks")))
    return made


def test_inspecting_from_start_to_end(world: CodeWorld, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["code", "ready"]) == 0
    assert main(["code", "inspect", world.consent_id, "R-1"]) == 0
    shown = capsys.readouterr().out
    assert "2 files read, copy deleted" in shown and "'src/mail.py' line 1" in shown
    assert "needs review" not in shown and "L-1 new, RBAC-01 at 'src/app.py' line 7" in shown
    assert "not copied, an unusual name: 1" in shown
    assert SECRET not in shown and "\x1b" not in shown
    assert list((world.folder / "data/code").iterdir()) == []
    assert main(["code", "compare", "R-1"]) == 0
    assert "L-1 needs review" in capsys.readouterr().out
    assert main(["code", "show", "R-1"]) == 0 and "L-1 needs review" in capsys.readouterr().out
    assert main(["code", "history", "R-1"]) == 0
    history = capsys.readouterr().out
    assert [line.split("  ")[1].partition(":")[0] for line in history.splitlines()] == [
        "copy", "hide secrets", "scan", "delete", "compare with findings",
    ]  # fmt: skip
    assert main(["code", "cleanup"]) == 0 and "deleted: 0" in capsys.readouterr().out


def test_names_from_the_project_cant_control_the_terminal(
    world: CodeWorld, capsys: pytest.CaptureFixture[str]
) -> None:
    with world.start("R-7"):
        pass
    record = world.inspector().record("R-7")
    assert record
    odd = record.model_copy(update={"not_inspected": ("a\x1b[2J.ts",)})
    cli._show(odd)  # pyright: ignore[reportPrivateUsage]
    shown = capsys.readouterr().out
    assert "not inspected" in shown and "\x1b" not in shown


def test_mistakes_are_explained(world: CodeWorld, capsys: pytest.CaptureFixture[str]) -> None:
    for words in (["show", "R-9"], ["history", "R-9"], ["compare", "R-9"]):
        assert main(["code", *words]) == 1
        assert "no code was inspected for R-9" in capsys.readouterr().err
    service = ConsentService(Store(world.folder / "consent.db"))
    service.withdraw(world.consent_id, "Olive Owner", "stop")
    assert main(["code", "inspect", world.consent_id, "R-1"]) == 1
    assert "withdrawn" in capsys.readouterr().err


def test_what_is_missing_is_named(
    world: CodeWorld, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PROVENSCAN_GITLEAKS", str(world.folder / "none"))
    monkeypatch.setattr(cli, "program", lambda: world.folder / "none")
    assert main(["code", "ready"]) == 1
    shown = capsys.readouterr().out
    assert "install-scanner" in shown and "uv sync --group code" in shown
    assert main(["code", "inspect", world.consent_id, "R-1"]) == 1
    assert "isn't installed" in capsys.readouterr().err
    assert list((world.folder / "data/code").iterdir()) == []


# The download


def packed(name: str = "gitleaks") -> bytes:
    made = io.BytesIO()
    with tarfile.open(fileobj=made, mode="w:gz") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(STUB)
        archive.addfile(info, io.BytesIO(STUB.encode()))
    return made.getvalue()


def expect(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
    sums = {tool.this_computer(): hashlib.sha256(body).hexdigest()}
    monkeypatch.setattr(tool, "_CHECKSUMS", sums)


def test_only_the_expected_file_is_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body, asked = packed(), list[str]()
    expect(monkeypatch, body)

    def get(url: str) -> bytes:
        asked.append(url)
        return body

    tool.install(tmp_path / "a/gitleaks", get)
    assert (tmp_path / "a/gitleaks").read_text() == STUB
    assert [p.name for p in (tmp_path / "a").iterdir()] == ["gitleaks"]
    assert asked[0].startswith("https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/")
    with pytest.raises(InspectionError, match="isn't the file that we expect"):
        tool.install(tmp_path / "b/gitleaks", lambda _: body + b"x")
    assert not (tmp_path / "b").exists()


def test_an_unknown_computer_and_a_wrong_archive_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = packed("other")
    expect(monkeypatch, body)
    with pytest.raises(InspectionError, match="no program in it"):
        tool.install(tmp_path / "gitleaks", lambda _: body)
    monkeypatch.setattr(tool, "_CHECKSUMS", {})
    with pytest.raises(InspectionError, match="this kind of computer"):
        tool.install(tmp_path / "gitleaks", lambda _: body)
    assert not (tmp_path / "gitleaks").exists()


def test_a_failed_download_is_explained() -> None:
    with pytest.raises(InspectionError, match="the download failed"):
        tool.download("http://127.0.0.1:9/x")


def test_the_checksums_are_whole_and_differ() -> None:
    sums = tool._CHECKSUMS  # pyright: ignore[reportPrivateUsage]
    assert len({*sums.values()}) == len(sums) == 4 and {len(one) for one in sums.values()} == {64}
