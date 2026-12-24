"""Copy exactly the approved code: one commit, the approved folders, and no risky files.

Git writes no files here. We read them out of the commit ourselves, so nothing that a project can
put into its repository is ever run: no hooks, no filters and no submodules.
"""

import os
import re
import shutil
import stat
import subprocess
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from provenscan.consent.models import CodeScope

SECONDS = 300
MOST_FILES, MOST_IN_FILE, MOST_BYTES = 20_000, 1_000_000, 200_000_000
FILES = "files"

ENVIRONMENT, KEYS = "an environment file", "a file for keys or passwords"
DATA, HISTORY = "a data dump", "version history"
_RISKY: tuple[tuple[str, str], ...] = (
    (ENVIRONMENT, r"\.env(\..*)?|.*\.env|\.envrc|\.flaskenv"),
    (
        KEYS,
        r".*\.(pem|key|p8|p12|pfx|jks|keystore|kdbx|ppk|asc|gpg|der|tfvars|tfstate(\..*)?)"
        r"|id_(rsa|dsa|ecdsa|ed25519).*|\.netrc|_netrc|\.pgpass|\.npmrc|\.pypirc|\.htpasswd"
        r"|\.git-credentials|\.dockercfg|\.dockerconfigjson|\.my\.cnf|kubeconfig|credentials(\..*)?"
        r"|(service[-_]?account|client[-_]?secret).*\.json|secrets?\.(ya?ml|json|toml|ini|txt)",
    ),
    (
        DATA,
        r".*\.(dump|bak|sqlite3?|db|mdb|accdb|mdf|ldf|rdb|csv|tsv|parquet|xlsx?|jsonl|ndjson)"
        r"|.*(dump|backup|export).*\.(sql|json|xml|txt)",
    ),
    (HISTORY, r".*\.(bundle|orig|rej)|\.git|\.hg|\.svn"),
    ("a packed file", r".*\.(zip|tar|gz|tgz|bz2|xz|zst|7z|rar|jar|war|whl|egg)"),
    # They tell a scanner what to skip. Whether a file is scanned isn't the project's choice.
    ("a setting for a scanner", r"\.semgrepignore|\.semgrep.*|\.?gitleaks.*|\.secrets\.baseline"),
)
_RISKY_NAMES = tuple((why, re.compile(pattern, re.IGNORECASE)) for why, pattern in _RISKY)
_RISKY_FOLDERS = {
    ".ssh": KEYS, ".aws": KEYS, ".gnupg": KEYS, ".kube": KEYS, ".docker": KEYS,
    ".git": HISTORY, ".hg": HISTORY, ".svn": HISTORY, ".semgrep": "a setting for a scanner",
}  # fmt: skip
_COPIED_ROWS = re.compile(rb"^COPY .+ FROM stdin;", re.MULTILINE | re.IGNORECASE)
_ROWS, MOST_ROWS = re.compile(rb"\bINSERT\s+INTO\b", re.IGNORECASE), 20


class InspectionError(Exception):
    """The code can't be inspected, or not any more. The message says why."""


class LeftOut(BaseModel):
    model_config = ConfigDict(frozen=True)

    file: str
    why: str


@dataclass
class Snapshot:
    """The copy. Only the files in `files` can be read, whatever name is asked for."""

    folder: Path
    commit: str
    files: frozenset[str]
    left_out: tuple[LeftOut, ...] = ()
    deleted: bool = field(default=False)

    @property
    def root(self) -> Path:
        return self.folder / FILES

    def read(self, name: str) -> str:
        """`..`, full paths and links can't work, because only exact names from the list do."""
        if self.deleted:
            raise InspectionError("the copy of the code has been deleted")
        if name not in self.files:
            raise InspectionError(f"{name[:200]!r} isn't in the approved copy of the code")
        try:
            handle = os.open(self.root / name, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as error:
            raise InspectionError("the copy of the code can't be read any more") from error
        with os.fdopen(handle, encoding="utf-8") as file:
            return file.read()

    def rewrite(self, name: str, text: str) -> None:
        """Only for taking secrets out."""
        self.read(name)
        path = self.root / name
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        path.write_text(text, encoding="utf-8", newline="")
        path.chmod(stat.S_IRUSR)


def _git(folder: Path, *words: str, data: bytes | None = None) -> bytes:
    """Run git with none of the settings that a repository could have an effect on."""
    environment = {name: v for name, v in os.environ.items() if not name.startswith("GIT_")}
    safe = ("core.hooksPath=/dev/null", "core.fsmonitor=false", "gc.auto=0", "maintenance.auto=0",
            "fetch.fsckObjects=true", "credential.interactive=never")  # fmt: skip
    command = ["git", "--git-dir", str(folder), *(x for one in safe for x in ("-c", one)), *words]
    try:
        done = subprocess.run(
            command, input=data, stdin=None if data is not None else subprocess.DEVNULL,
            capture_output=True, timeout=SECONDS, cwd=folder,
            env=environment | {
                "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "file:https:ssh",
                "GIT_SSH_COMMAND": "ssh -o BatchMode=yes", "GIT_NO_REPLACE_OBJECTS": "1",
            },
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InspectionError(f"git didn't finish: {type(error).__name__}") from None
    if done.returncode:
        # Git's own words can hold the address, and an address can hold a password.
        raise InspectionError(f"git {words[0]} failed. Is this commit in the approved repository?")
    return done.stdout


def _covers(folders: Iterable[str], name: str) -> bool:
    for folder in folders:
        parts = [part for part in folder.split("/") if part not in ("", ".")]
        if name.split("/")[: len(parts)] == parts:
            return True
    return False


def _odd(name: str) -> bool:
    parts = name.split("/")
    return "\\" in name or not name.isprintable() or any(p in ("", ".", "..") for p in parts)


def risky(name: str) -> str:
    """Why a file must be left out because of its name, or nothing."""
    *folders, last = name.split("/")
    for folder in folders:
        if why := _RISKY_FOLDERS.get(folder.casefold()):
            return why
    return next((why for why, pattern in _RISKY_NAMES if pattern.fullmatch(last)), "")


def _risky_inside(name: str, body: bytes) -> str:
    if b"\0" in body:
        return "not text"
    try:
        body.decode()
    except UnicodeDecodeError:
        return "not UTF-8 text"
    if name.casefold().endswith(".sql") and (
        _COPIED_ROWS.search(body) or len(_ROWS.findall(body)) > MOST_ROWS
    ):
        return DATA
    return ""


def _listed(repo: Path, scope: CodeScope) -> tuple[dict[str, str], list[LeftOut]]:
    """The files to copy with their object IDs, and what is left out because of its name."""
    wanted: dict[str, str] = {}
    left: list[LeftOut] = []
    used: set[str] = set()
    for line in _git(repo, "ls-tree", "-r", "-z", "-l", scope.commit).split(b"\0"):
        if not line:
            continue
        head, _, raw = line.partition(b"\t")
        mode, _, digest, size = head.decode().split()
        name = raw.decode(errors="replace")
        for folder in scope.folders:
            if _covers([folder], name):
                used.add(folder)
        if not _covers(scope.folders, name):
            continue
        why = {"120000": "a link", "160000": "another repository"}.get(mode, "")
        if not why and ("\ufffd" in name or _odd(name)):
            why = "an unusual name"
        if not why:
            why = risky(name) or ("too large" if int(size) > MOST_IN_FILE else "")
        if why:
            left.append(LeftOut(file=name, why=why))
        else:
            wanted[name] = digest
    if missing := [folder for folder in scope.folders if folder not in used]:
        raise InspectionError(f"the commit has no such folder: {', '.join(missing)}")
    if len(wanted) > MOST_FILES:
        raise InspectionError(f"more than {MOST_FILES:,} files is too many to read")
    return wanted, left


def _bodies(repo: Path, digests: list[str]) -> Iterable[bytes]:
    data = _git(repo, "cat-file", "--batch", data="".join(f"{d}\n" for d in digests).encode())
    at = 0
    for _ in digests:
        end = data.index(b"\n", at)
        size = int(data[at:end].split()[2])
        yield data[end + 1 : end + 1 + size]
        at = end + 1 + size + 1


def take(scope: CodeScope, folder: Path) -> Snapshot:
    """Make the copy in `folder`, which must be new. If anything fails, nothing is left there."""
    try:
        folder.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        raise InspectionError(f"there is a copy already: {folder.name}") from None
    try:
        return _take(scope, folder)
    except BaseException:
        remove(folder)
        raise


def _take(scope: CodeScope, folder: Path) -> Snapshot:
    repo = folder / "repo"
    repo.mkdir()
    kind = "sha256" if len(scope.commit) == 64 else "sha1"
    _git(repo, "init", "-q", "--bare", f"--object-format={kind}")
    _git(repo, "fetch", "-q", "--depth=1", "--no-tags", "--no-recurse-submodules",
         "--no-write-fetch-head", "--", scope.repository, scope.commit)  # fmt: skip
    if _git(repo, "cat-file", "-t", scope.commit).strip() != b"commit":
        raise InspectionError("the approved ID isn't a commit")
    wanted, left = _listed(repo, scope)
    root, total = folder / FILES, 0
    root.mkdir()
    kept: set[str] = set()
    for name, body in zip(wanted, _bodies(repo, list(wanted.values())), strict=True):
        total += len(body)
        if total > MOST_BYTES:
            raise InspectionError(f"the code is larger than {MOST_BYTES // 1_000_000} MB")
        if why := _risky_inside(name, body):
            left.append(LeftOut(file=name, why=why))
            continue
        path = root / name
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as file:
                file.write(body)
        except OSError:  # on some disks A.py and a.py are the same file
            left.append(LeftOut(file=name, why="the same name as another file"))
            continue
        path.chmod(stat.S_IRUSR)
        kept.add(name)
    remove(repo)  # with it goes the history
    return Snapshot(folder, scope.commit, frozenset(kept), tuple(left))


def remove(folder: Path) -> bool:
    """Delete a copy. Return False if there was none, and raise if anything is left."""
    if not folder.exists():
        return False
    shutil.rmtree(folder, ignore_errors=True)
    if folder.exists():
        for path in (folder, *folder.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                path.chmod(stat.S_IRWXU)
        shutil.rmtree(folder, ignore_errors=True)
    if folder.exists():
        raise InspectionError(f"the copy of the code couldn't be deleted: {folder}")
    return True


def summary(left_out: Iterable[LeftOut]) -> dict[str, int]:
    return dict(sorted(Counter(one.why for one in left_out).items()))
