import re
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from provenscan.cli import main
from provenscan.consent.models import parse_details
from provenscan.consent.service import ConsentDecision, ConsentService
from provenscan.consent.store import Store
from tests.consent_samples import LEAD, OWNER, request

EXAMPLES = Path(__file__).parent.parent / "examples"


class Terminal:
    def __init__(self, folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.db, self._capsys = folder / "consent.db", capsys
        self.request = folder / "request.yaml"
        now = datetime.now(UTC)
        details = request(starts_at=now - timedelta(hours=1), ends_at=now + timedelta(days=1))
        self.request.write_text(yaml.safe_dump(details))

    def run(self, *words: str) -> tuple[int, str]:
        code = main(["consent", "--db", str(self.db), *words])
        output = self._capsys.readouterr()
        return code, output.out + output.err

    def active(self) -> str:
        self.run("policy", "--add-lead", LEAD, "--by", "Setup", "--reason", "first lead")
        _, output = self.run("create", "--file", str(self.request), "--by", OWNER)
        found = re.match(r"C-\w+", output)
        assert found
        self.run("approve", found[0], "--as", "owner", "--by", OWNER)
        self.run("approve", found[0], "--as", "security", "--by", LEAD)
        return found[0]


@pytest.fixture
def terminal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Terminal:
    return Terminal(tmp_path, capsys)


def test_the_risk_of_sharing_code_is_said_before_the_approvals(terminal: Terminal) -> None:
    warning = "no scanner finds every one"
    assert warning not in terminal.run("show", terminal.active())[1], "Option 1 has no code"
    details = yaml.safe_load(terminal.request.read_text()) | {
        name: request(2)[name] for name in ("option", "code_scope")
    }
    terminal.request.write_text(yaml.safe_dump(details))
    _, output = terminal.run("create", "--file", str(terminal.request), "--by", OWNER)
    assert warning in output
    consent = output.split()[0]
    for kind, by in (("owner", OWNER), ("security", LEAD)):
        assert warning in terminal.run("approve", consent, "--as", kind, "--by", by)[1]
    assert warning not in terminal.run("approve", consent, "--as", "code_sharing", "--by", LEAD)[1]


def test_create_approve_check_and_withdraw(terminal: Terminal) -> None:
    consent = terminal.active()
    assert terminal.run("check", consent) == (0, "allowed: permission is active\n")
    code, output = terminal.run("withdraw", consent, "--by", OWNER, "--reason", "done")
    assert (code, output) == (0, f"{consent} is withdrawn\n")
    assert terminal.run("check", consent) == (1, "NOT allowed: permission is withdrawn\n")
    _, history = terminal.run("history", consent)
    assert [line.split(": ")[1].split(" ->")[0] for line in history.splitlines()] == [
        "create", "approve owner", "approve security", "withdraw",
    ]  # fmt: skip


def test_edit_asks_for_approvals_again(terminal: Terminal, tmp_path: Path) -> None:
    consent = terminal.active()
    change = tmp_path / "change.yaml"
    change.write_text("areas: [jwt]")
    _, output = terminal.run(
        "edit", consent, "--file", str(change), "--by", OWNER, "--reason", "less"
    )
    assert output == f"{consent} is draft, waiting for: owner, security\n"


def test_mistakes_are_explained_without_a_traceback(terminal: Terminal, tmp_path: Path) -> None:
    incomplete = tmp_path / "bad.yaml"
    incomplete.write_text("project: X")
    code, output = terminal.run("create", "--file", str(incomplete), "--by", OWNER)
    assert code == 1 and "emergency_contact: missing" in output
    for words in (["show", "C-none"], ["history", "C-none"], ["check", "C-none"]):
        code, output = terminal.run(*words)
        assert code == 1 and "no permission with ID C-none" in output
    assert terminal.run("create", "--file", "missing.yaml", "--by", OWNER)[0] == 1


@pytest.mark.parametrize("name", ["consent-option-1.yaml", "consent-option-2.yaml"])
def test_the_examples_are_valid(name: str) -> None:
    parse_details(yaml.safe_load((EXAMPLES / name).read_text()))


def test_withdrawing_from_another_process_stops_a_watcher_in_time(terminal: Terminal) -> None:
    consent = terminal.active()
    seen: list[ConsentDecision] = []
    watcher = threading.Thread(
        target=ConsentService(Store(terminal.db)).watch,
        args=(consent, seen.append, threading.Event()),
    )
    watcher.start()
    code = "import sys; from provenscan.cli import main; sys.exit(main())"
    words = ["consent", "--db", str(terminal.db), "withdraw", consent, "--by", OWNER]
    subprocess.run([sys.executable, "-c", code, *words, "--reason", "stop"], check=True)
    withdrawn = time.monotonic()
    watcher.join(timeout=5)
    assert time.monotonic() - withdrawn < 5
    assert [decision.state for decision in seen] == ["withdrawn"]
