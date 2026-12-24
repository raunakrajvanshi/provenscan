"""A project's code in a real git repository, a real Option 2 permission, and the real steps."""

import os
import subprocess
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from provenscan.code_inspection.scanner import Scan
from provenscan.code_inspection.secrets import Search, our_search
from provenscan.code_inspection.service import CodeInspector, Inspection
from provenscan.code_inspection.snapshot import Snapshot
from provenscan.consent.models import CodeScope
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from tests.consent_samples import LEAD, OWNER, START, request

RUN = "R-1"
PAGE = """from fastapi import FastAPI

app = FastAPI()


@app.get("/notes/{note_id}")
def read_note(note_id: int, me: User = signed_in):
    return db.one("SELECT id, title FROM notes WHERE id = %s", note_id)


@app.get("/search")
def search(q: str, me: User = signed_in):
    allow(me, "notes")
    return db.execute(f"SELECT id FROM notes WHERE title LIKE '%{q}%'")
"""


def git(folder: Path, *words: str, data: bytes | None = None) -> str:
    """Git for the project's developers. Their settings are left out, so that tests repeat."""
    clean = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    who = ("-c", "user.name=Dev", "-c", "user.email=dev@clinic.test", "-c", "commit.gpgsign=false",
           "-c", "protocol.file.allow=always")  # fmt: skip
    return subprocess.run(
        ["git", *who, *words], cwd=folder, check=True, capture_output=True, input=data,
        env=clean | {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
    ).stdout.decode().strip()  # fmt: skip


def commit(folder: Path, files: dict[str, str | bytes], message: str = "work") -> str:
    """Write files, commit them, and return the commit's ID."""
    if not (folder / ".git").exists():
        folder.mkdir(parents=True, exist_ok=True)
        git(folder, "init", "-q", "-b", "main")
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    git(folder, "add", "-A", "-f")
    git(folder, "commit", "-q", "--allow-empty", "-m", message)
    return git(folder, "rev-parse", "HEAD")


def nothing(_: Snapshot) -> Scan:
    return Scan((), ())


class CodeWorld:
    def __init__(
        self, folder: Path, files: dict[str, str | bytes] | None = None, *,
        folders: tuple[str, ...] = ("src",), approve: bool = True, **details: Any,  # noqa: ANN401
    ) -> None:  # fmt: skip
        self.now: datetime = START + timedelta(hours=1)
        self.folder, self.repository = folder, folder / "project"
        self.commit = commit(self.repository, files or {"src/app.py": PAGE})
        self.consent = ConsentService(Store(folder / "consent.db"), lambda: self.now)
        self.consent.set_policy("Setup", "first lead", add_lead=LEAD)
        self.scope = CodeScope(repository=str(self.repository), commit=self.commit, folders=folders)
        self.consent_id = self.permission(**details) if approve else ""

    def permission(self, *kinds: str, **details: Any) -> str:  # noqa: ANN401
        """A new permission with these approvals. Without any, it gets all of them."""
        wanted = request(2, **({"code_scope": self.scope.model_dump()} | details))
        made = self.consent.create(wanted, OWNER)
        needed = ("owner", "security", *(["code_sharing"] if wanted.get("code_scope") else []))
        for kind in kinds or needed:
            by = OWNER if kind == "owner" else LEAD
            self.consent.approve(made.id, kind, by)  # pyright: ignore[reportArgumentType]
        return made.id

    @property
    def copies(self) -> Path:
        return self.folder / "copies"

    def left(self) -> list[str]:
        """What is still in the folder for copies."""
        return sorted(p.name for p in self.copies.iterdir()) if self.copies.exists() else []

    def inspector(
        self, searches: Iterable[Search] = (our_search,), *,
        look: Callable[[Snapshot], Scan] = nothing,
    ) -> CodeInspector:  # fmt: skip
        """Without `look`, no code rules run, because starting Semgrep takes seconds."""
        return CodeInspector(
            self.consent, Store(self.folder / "code.db", about="code"), self.copies, searches,
            look=look, clock=lambda: self.now, every=0.02,
        )  # fmt: skip

    def start(self, run: str = RUN, **more: Any) -> Inspection:  # noqa: ANN401
        return self.inspector(**more).start(self.consent_id, run)
