"""Search the copy with our own fixed rules. Semgrep only parses the code and never runs it.

The project has no say in it: its settings and "skip this" comments are ignored, nothing is loaded
from the internet, and no data about the code is sent anywhere.
"""

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from provenscan.code_inspection.snapshot import InspectionError, Snapshot

RULES = Path(__file__).with_name("rules")
SECONDS = 600
INSPECTED = {".py": "Python"}
OTHER_LANGUAGES = {
    ".c": "C", ".cc": "C++", ".cpp": "C++", ".cs": "C#", ".cshtml": "C#", ".ex": "Elixir",
    ".go": "Go", ".groovy": "Groovy", ".html": "HTML templates", ".java": "Java",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".kt": "Kotlin", ".php": "PHP", ".pl": "Perl", ".pyx": "Cython", ".ipynb": "Notebooks",
    ".rb": "Ruby", ".rs": "Rust", ".scala": "Scala", ".sh": "Shell", ".sql": "SQL",
    ".swift": "Swift", ".ts": "TypeScript", ".tsx": "TypeScript", ".vb": "Visual Basic",
    ".vue": "Vue", ".svelte": "Svelte",
}  # fmt: skip
"""What a reader could take for clean unless we say that nobody looked at it."""


@dataclass(frozen=True)
class Spot:
    """One place where a rule matched."""

    rule: str
    entry_id: str
    also: tuple[str, ...]
    file: str
    line: int
    last_line: int
    reason: str


@dataclass(frozen=True)
class Scan:
    spots: tuple[Spot, ...]
    not_inspected: tuple[str, ...]


def program() -> Path:
    return Path(sys.executable).with_name("semgrep")


def _run(snapshot: Snapshot) -> dict[str, Any]:
    home = snapshot.folder / "scanner"  # outside the project's files, and deleted with them
    home.mkdir(exist_ok=True)
    command = [
        str(program()), "scan", "--config", str(RULES), "--json", "--metrics=off",
        "--disable-version-check", "--disable-nosem", "--no-git-ignore",
        "--x-ignore-semgrepignore-files", "--max-target-bytes=0", "--timeout=60",
        "--timeout-threshold=0", "--jobs=2", str(snapshot.root),
    ]  # fmt: skip
    environment = {
        "PATH": f"{program().parent}:/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home),
        "LANG": "C.UTF-8", "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_SETTINGS_FILE": str(home / "settings.yml"),
        "SEMGREP_LOG_FILE": str(home / "semgrep.log"),
        # Nobody listens there, so even a future version can't call home by accident.
        "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
    }  # fmt: skip
    if certificates := os.environ.get("SSL_CERT_FILE"):
        environment["SSL_CERT_FILE"] = certificates  # it won't start if this machine needs one
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=SECONDS, cwd=home, env=environment,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
        answer: dict[str, Any] = json.loads(done.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise InspectionError(f"the code scan didn't finish: {type(error).__name__}") from None
    if done.returncode:
        raise InspectionError(f"the code scan failed (exit code {done.returncode})")
    return answer


def _name(snapshot: Snapshot, path: str) -> str:
    return Path(path).relative_to(snapshot.root).as_posix()


def scan(snapshot: Snapshot) -> Scan:
    ours = {name for name in snapshot.files if Path(name).suffix in INSPECTED}
    if not ours:
        return Scan((), _not_inspected(snapshot, set()))
    answer = _run(snapshot)
    seen = {_name(snapshot, path) for path in answer["paths"]["scanned"]}
    # A file that was read only in part could hide something, so it isn't "inspected".
    broken = {
        _name(snapshot, place)
        for error in answer["errors"]
        for place in {error.get("path"), *(s.get("path") for s in error.get("spans") or ())}
        if place
    }
    if any(not error.get("path") and not error.get("spans") for error in answer["errors"]):
        raise InspectionError("the code scan reported a fault")
    spots = [
        Spot(
            rule=one["check_id"].rpartition(".")[2], entry_id=one["extra"]["metadata"]["entry"],
            also=tuple(one["extra"]["metadata"].get("also", ())),
            file=_name(snapshot, one["path"]), line=one["start"]["line"],
            last_line=one["end"]["line"], reason=" ".join(one["extra"]["message"].split()),
        )
        for one in answer["results"]
    ]  # fmt: skip
    return Scan(tuple(spots), _not_inspected(snapshot, (ours - seen) | (ours & broken)))


def _not_inspected(snapshot: Snapshot, faulty: set[str]) -> tuple[str, ...]:
    count: dict[str, int] = {}
    for name in snapshot.files:
        if language := OTHER_LANGUAGES.get(Path(name).suffix.lower()):
            count[language] = count.get(language, 0) + 1
    others = [f"{language}: {n} file{'s' if n > 1 else ''}" for language, n in count.items()]
    return (*sorted(others), *(f"{name}: the scanner couldn't read all of it"
                               for name in sorted(faulty)))  # fmt: skip
