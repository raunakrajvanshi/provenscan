"""The report commands."""

from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.library.catalogue import approve
from provenscan.reports import cli
from provenscan.reports.plain import read_plain
from tests.consent_samples import LEAD, OWNER, START
from tests.report_world import DEVELOPER, PASSWORD, PROJECT, ReportWorld


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportWorld:
    for name, path in {
        "RUNS": "", "LIBRARY": "", "GATEWAY_DB": "gateway.db", "CONSENT_DB": "consent.db",
    }.items():  # fmt: skip
        monkeypatch.setenv(f"PROVENSCAN_{name}", str(tmp_path / path))
    return ReportWorld(tmp_path)


def typed(monkeypatch: pytest.MonkeyPatch, *passwords: str) -> None:
    answers = iter(passwords)

    def answer(_: str) -> str:
        return next(answers)

    monkeypatch.setattr(cli, "getpass", answer)


def test_accounts(
    world: ReportWorld, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    account = ["report", "account", OWNER, "--by", LEAD]
    typed(monkeypatch, PASSWORD, PASSWORD)
    assert main(account) == 0 and "can sign in" in capsys.readouterr().out
    assert world.people.sign_in(OWNER, PASSWORD) and not world.people.sees_all_totals(OWNER)
    typed(monkeypatch, PASSWORD, PASSWORD)
    assert main([*account, "--leader"]) == 0 and world.people.sees_all_totals(OWNER)
    typed(monkeypatch, PASSWORD, "something else")
    assert main(account) == 1 and "aren't the same" in capsys.readouterr().err
    typed(monkeypatch, "short", "short")
    assert main(account) == 1 and "at least 12" in capsys.readouterr().err
    assert main(["report", "remove-account", OWNER, "--by", LEAD]) == 0
    assert world.people.sign_in(OWNER, PASSWORD) is None


def test_developers(world: ReportWorld, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["report", "allow", PROJECT, DEVELOPER, "--by", OWNER]) == 0
    assert f"developers of '{PROJECT}': '{DEVELOPER}'" in capsys.readouterr().out
    assert main(["report", "disallow", PROJECT, DEVELOPER, "--by", DEVELOPER]) == 1
    assert "only the owner or a security lead" in capsys.readouterr().err
    assert main(["report", "disallow", PROJECT, DEVELOPER, "--by", LEAD]) == 0
    assert "nobody" in capsys.readouterr().out and world.people.developers(PROJECT) == ()


def test_views(world: ReportWorld, capsys: pytest.CaptureFixture[str]) -> None:
    world.people.log("Eve\x1b[2J", "refused: view report", PROJECT)
    assert main(["report", "views"]) == 0
    shown = capsys.readouterr().out
    assert f"refused: view report '{PROJECT}'" in shown and "\x1b" not in shown


def test_cleanup_uses_the_real_time(world: ReportWorld, capsys: pytest.CaptureFixture[str]) -> None:
    """The invented permission lies in the future, so nothing is due."""
    world.check()
    assert main(["report", "cleanup"]) == 0
    assert "nothing had to be deleted" in capsys.readouterr().out
    assert world.findings.findings(PROJECT)


def test_the_site_listens_on_this_computer_only(
    world: ReportWorld, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    import shutil

    from tests import library_world

    shutil.copytree(library_world.DATA, tmp_path / "library")
    monkeypatch.setenv("PROVENSCAN_LIBRARY", str(tmp_path / "library"))
    started: list[dict[str, object]] = []

    def start(_: object, **settings: object) -> None:
        started.append(settings)

    monkeypatch.setattr("uvicorn.run", start)
    assert main(["report", "serve", "--port", "8123"]) == 0
    assert started[0]["host"] == "127.0.0.1" and started[0]["port"] == 8123
    assert "http://127.0.0.1:8123" in capsys.readouterr().out and world


def test_the_plain_texts_are_approved_like_the_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    show = ["library", "--data", str(tmp_path), "show", "PLAIN-TEXTS"]
    assert main(show) == 1
    shown = capsys.readouterr().out
    assert "PLAIN-TEXTS, version 1" in shown and "Status: not approved" in shown
    texts = read_plain()
    approve(tmp_path / "approvals.yaml", [texts], [texts.id], LEAD, START)
    assert main(show) == 0 and "Status: approved" in capsys.readouterr().out
