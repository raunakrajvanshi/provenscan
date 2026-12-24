"""Only the approved commit and folders are copied, and nothing outside the copy can be read."""

import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from provenscan.code_inspection import reader, snapshot
from provenscan.code_inspection.snapshot import InspectionError, Snapshot, risky, take
from provenscan.consent.models import CodeScope
from tests.code_world import commit, git


def scope(project: Path, digest: str, *folders: str) -> CodeScope:
    return CodeScope(repository=str(project), commit=digest, folders=folders or ("src",))


def copy(tmp_path: Path, files: dict[str, str | bytes], *folders: str) -> Snapshot:
    digest = commit(tmp_path / "project", files)
    return take(scope(tmp_path / "project", digest, *folders), tmp_path / "copy")


# The scope


def test_only_the_approved_folders_are_copied(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "src/a.py": "a = 1\n", "src/deep/b.py": "b = 1\n", "srcs/c.py": "c = 1\n",
        "other/d.py": "d = 1\n", "e.py": "e = 1\n", "lib/f/g.py": "g = 1\n", "lib/h.py": "h = 1\n",
    }  # fmt: skip
    made = copy(tmp_path, files, "src/", "lib/f")
    assert made.files == {"src/a.py", "src/deep/b.py", "lib/f/g.py"}
    on_disk = {p.relative_to(made.root).as_posix() for p in made.root.rglob("*") if p.is_file()}
    assert on_disk == made.files
    for name in ("other/d.py", "srcs/c.py", "e.py", "lib/h.py"):
        with pytest.raises(InspectionError, match="isn't in the approved copy"):
            made.read(name)


@pytest.mark.parametrize("everything", [".", "./", ""])
def test_a_dot_means_the_whole_repository(tmp_path: Path, everything: str) -> None:
    assert copy(tmp_path, {"a.py": "a\n", "src/b.py": "b\n"}, everything).files == {
        "a.py", "src/b.py",
    }  # fmt: skip


def test_only_the_approved_commit_is_copied(tmp_path: Path) -> None:
    project = tmp_path / "project"
    old = commit(project, {"src/a.py": "old = 1\n"})
    approved = commit(project, {"src/a.py": "approved = 1\n"})
    commit(project, {"src/a.py": "new = 1\n", "src/new.py": "x\n"})
    made = take(scope(project, approved), tmp_path / "copy")
    assert made.read("src/a.py") == "approved = 1\n" and made.files == {"src/a.py"}
    assert made.commit == approved != old


def test_no_version_history_is_left_in_the_copy(tmp_path: Path) -> None:
    project = tmp_path / "project"
    commit(project, {"src/a.py": 'password = "removed-long-ago"\n'})
    digest = commit(project, {"src/a.py": "a = 1\n"})
    made = take(scope(project, digest), tmp_path / "copy")
    assert [p.name for p in made.folder.iterdir()] == ["files"]
    everything = b"".join(p.read_bytes() for p in made.folder.rglob("*") if p.is_file())
    assert b"removed-long-ago" not in everything and everything == b"a = 1\n"


@pytest.mark.parametrize(
    ("repository", "change"),
    [
        ("{project}", {"commit": "b" * 40}),
        ("{project}", {"folders": ("src", "nowhere")}),
        ("{project}-missing", {}),
        ("ext::sh -c touch% {tmp}/ran", {}),
        ("--upload-pack=touch {tmp}/ran", {}),
        ("http://127.0.0.1:9/x.git", {}),
    ],
)
def test_a_wrong_scope_leaves_nothing_behind(
    tmp_path: Path, repository: str, change: dict[str, object]
) -> None:
    project = tmp_path / "project"
    digest = commit(project, {"src/a.py": "a\n"})
    named = repository.format(project=project, tmp=tmp_path)
    asked = scope(project, digest).model_copy(update={"repository": named} | change)
    with pytest.raises(InspectionError) as error:
        take(asked, tmp_path / "copy")
    assert not (tmp_path / "copy").exists() and not (tmp_path / "ran").exists()
    assert str(tmp_path) not in str(error.value)  # an address could hold a password


def test_an_id_of_something_else_is_refused(tmp_path: Path) -> None:
    project = tmp_path / "project"
    commit(project, {"src/a.py": "a\n"})
    tree = git(project, "rev-parse", "HEAD^{tree}")
    with pytest.raises(InspectionError):
        take(scope(project, tree), tmp_path / "copy")


def test_a_copy_is_never_mixed_with_an_older_one(tmp_path: Path) -> None:
    (tmp_path / "copy").mkdir()
    (tmp_path / "copy/keep").write_text("x")
    digest = commit(tmp_path / "project", {"src/a.py": "a\n"})
    with pytest.raises(InspectionError, match="already"):
        take(scope(tmp_path / "project", digest), tmp_path / "copy")
    assert (tmp_path / "copy/keep").exists()


# What is left out


@pytest.mark.parametrize(
    ("name", "why"),
    [
        (".env", snapshot.ENVIRONMENT), (".env.local", snapshot.ENVIRONMENT),
        ("prod.env", snapshot.ENVIRONMENT), (".ENV", snapshot.ENVIRONMENT),
        ("server.pem", snapshot.KEYS), ("id_rsa", snapshot.KEYS), ("id_ed25519.old", snapshot.KEYS),
        ("app.p12", snapshot.KEYS), (".npmrc", snapshot.KEYS), ("credentials", snapshot.KEYS),
        ("secrets.yaml", snapshot.KEYS), ("service-account-prod.json", snapshot.KEYS),
        (".aws/config", snapshot.KEYS), (".ssh/config", snapshot.KEYS),
        ("main.tfstate", snapshot.KEYS), ("people.csv", snapshot.DATA),
        ("clinic.sqlite3", snapshot.DATA), ("backup-2026.sql", snapshot.DATA),
        ("users_dump.json", snapshot.DATA), ("all.bundle", snapshot.HISTORY),
        (".hg/store", snapshot.HISTORY), ("old.zip", "a packed file"),
        (".semgrepignore", "a setting for a scanner"),
        (".gitleaksignore", "a setting for a scanner"),
        (".gitleaks.toml", "a setting for a scanner"),
    ],
)  # fmt: skip
def test_risky_files_are_left_out_and_reported(tmp_path: Path, name: str, why: str) -> None:
    made = copy(tmp_path, {f"src/{name}": "x = 1\n", "src/a.py": "a\n"})
    assert made.files == {"src/a.py"}
    assert [(one.file, one.why) for one in made.left_out] == [(f"src/{name}", why)]


@pytest.mark.parametrize(
    "name",
    ["environment.py", "keys.py", "tokens.py", "schema.sql", "csv_export.py", "monkey.py",
     "credentials_form.py", "secrets.py", "backup.py", "Dockerfile", ".gitignore"],
)  # fmt: skip
def test_ordinary_code_is_kept(name: str) -> None:
    assert risky(f"src/{name}") == ""


def test_dumps_and_other_kinds_of_data_are_recognised_inside(tmp_path: Path) -> None:
    rows = "INSERT INTO people VALUES (1, 'Ann');\n"
    made = copy(tmp_path, {
        "src/schema.sql": "CREATE TABLE notes (id int);\n" + rows * 2,
        "src/people.sql": rows * 30,
        "src/copied.sql": "COPY public.people (id, name) FROM stdin;\n1\tAnn\n",
        "src/logo.bin": b"\x00\x01", "src/latin.py": "caf\xe9 = 1\n".encode("latin-1"),
        "src/huge.py": "a = 1\n" * 200_000,
    })  # fmt: skip
    assert made.files == {"src/schema.sql"}
    assert {one.file: one.why for one in made.left_out} == {
        "src/people.sql": snapshot.DATA, "src/copied.sql": snapshot.DATA,
        "src/logo.bin": "not text",
        "src/latin.py": "not UTF-8 text", "src/huge.py": "too large",
    }  # fmt: skip


def test_links_and_other_repositories_are_left_out(tmp_path: Path) -> None:
    project, outside = tmp_path / "project", tmp_path / "outside.py"
    outside.write_text("outside = 1\n")
    other = commit(tmp_path / "other", {"x.py": "x\n"})
    (project / "src").mkdir(parents=True)
    (project / "src/file.py").symlink_to(outside)
    (project / "src/folder").symlink_to(tmp_path)
    commit(project, {"src/a.py": "a\n"})
    git(project, "update-index", "--add", "--cacheinfo", f"160000,{other},src/module")
    git(project, "commit", "-q", "-m", "a module")
    made = take(scope(project, git(project, "rev-parse", "HEAD")), tmp_path / "copy")
    assert made.files == {"src/a.py"}
    assert {one.file: one.why for one in made.left_out} == {
        "src/file.py": "a link", "src/folder": "a link", "src/module": "another repository",
    }  # fmt: skip


def test_names_that_could_escape_or_confuse_are_left_out(tmp_path: Path) -> None:
    """Git's own commands refuse some of these, but a repository can be made without them."""
    project = tmp_path / "project"
    commit(project, {"src/a.py": "a\n"})
    blob = git(project, "hash-object", "-w", "--stdin", data=b"escaped\n")
    inner = git(project, "mktree", data=f"100644 blob {blob}\tpwned.py\n".encode())
    listing = "".join(
        f"{kind}\t{name}\0"
        for kind, name in (
            (f"040000 tree {inner}", ".."),
            (f"100644 blob {blob}", "a.py"),
            (f"100644 blob {blob}", "b\nc.py"),
            (f"100644 blob {blob}", "d\\e.py"),
        )  # fmt: skip
    )
    src = git(project, "mktree", "-z", data=listing.encode())
    root = git(project, "mktree", data=f"040000 tree {src}\tsrc\n".encode())
    digest = git(project, "commit-tree", root, "-m", "bad names")
    git(project, "update-ref", "refs/heads/bad", digest)
    try:
        made = take(scope(project, digest), tmp_path / "copy")
    except InspectionError:
        assert not (tmp_path / "copy").exists()  # git itself may refuse such a commit
    else:
        assert made.files == {"src/a.py"} and len(made.left_out) == 3
    assert not list(tmp_path.rglob("pwned.py"))


def test_odd_names_are_left_out_even_where_git_allows_them(tmp_path: Path) -> None:
    project = tmp_path / "project"
    commit(project, {"src/a.py": "a\n"})
    blob = git(project, "hash-object", "-w", "--stdin", data=b"odd\n")
    names = ("a.py", "b\nc.py", "d\\e.py")
    listing = "".join(f"100644 blob {blob}\t{name}\0" for name in names)
    src = git(project, "mktree", "-z", data=listing.encode())
    root = git(project, "mktree", data=f"040000 tree {src}\tsrc\n".encode())
    digest = git(project, "commit-tree", root, "-m", "odd names")
    git(project, "update-ref", "refs/heads/odd", digest)
    made = take(scope(project, digest), tmp_path / "copy")
    assert made.files == {"src/a.py"} and len(made.left_out) == 2


@pytest.mark.parametrize(
    "name", ["../a.py", "src/../a.py", "src/..", "/a.py", "src//a.py", "./a.py", "a\x1b.py", "a\\b"]
)
def test_a_name_that_could_lead_elsewhere_is_odd(name: str) -> None:
    """Git refuses some of these itself. This check doesn't rely on that."""
    assert snapshot._odd(name)  # pyright: ignore[reportPrivateUsage]
    assert not snapshot._odd("src/..a/b..py")  # pyright: ignore[reportPrivateUsage]


def test_limits_stop_a_copy_that_is_too_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files: dict[str, str | bytes] = {f"src/{n}.py": f"{n}\n" * 10 for n in range(5)}
    monkeypatch.setattr(snapshot, "MOST_FILES", 4)
    with pytest.raises(InspectionError, match="files"):
        copy(tmp_path, files)
    monkeypatch.setattr(snapshot, "MOST_FILES", 5)
    monkeypatch.setattr(snapshot, "MOST_BYTES", 50)
    with pytest.raises(InspectionError, match="larger"):
        copy(tmp_path, files)
    assert not (tmp_path / "copy").exists()


# Reading


def test_the_copy_is_read_only(tmp_path: Path) -> None:
    made = copy(tmp_path, {"src/run.sh": "echo\n"})
    mode = (made.root / "src/run.sh").stat().st_mode
    assert not mode & (stat.S_IWUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IROTH)
    assert stat.S_IMODE(made.folder.stat().st_mode) == 0o700


def test_a_folder_is_not_mixed_up_with_one_that_starts_alike(tmp_path: Path) -> None:
    made = copy(tmp_path, {"src/a/x.py": "one\n", "src/ab/y.py": "one\n"})
    assert reader.listing(made, "src/a") == reader.listing(made, "src/a/") == "src/a/x.py"
    assert "src/ab" not in reader.search(made, "one", "src/a")


ESCAPES = ["../project/src/a.py", "/etc/passwd", "src/../src/a.py", "./src/a.py", "src//a.py",
           "src/a.py/", "src/a.py\0", "~/.ssh/id_rsa", "files/src/a.py", "SRC/A.PY",
           ""]  # fmt: skip


@pytest.mark.parametrize("name", ESCAPES)
def test_paths_outside_the_copy_are_refused(tmp_path: Path, name: str) -> None:
    made = copy(tmp_path, {"src/a.py": "a\n"})
    with pytest.raises(InspectionError):
        reader.read(made, name)
    if name:
        with pytest.raises(InspectionError):
            reader.search(made, "a", name)
        with pytest.raises(InspectionError):
            reader.listing(made, name)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.sampled_from(["..", ".", "", "src", "a.py", "etc", "~", "passwd", "%2e%2e",
                                 "\\", "secret.txt"]), max_size=6), st.booleans())  # fmt: skip
def test_no_path_reads_anything_but_a_file_of_the_copy(parts: list[str], full: bool) -> None:
    """Design property P2."""
    made = _shared()
    name = ("/" if full else "") + "/".join(parts)
    looks: tuple[Callable[[str], str], ...] = (
        made.read, lambda one: reader.read(made, one), lambda one: reader.search(made, "a", one),
    )  # fmt: skip
    for look in looks:
        try:
            text = look(name)
        except InspectionError:
            continue
        assert "outside" not in text and ("a = 1" in text or text == "nothing was found")


_made: list[Snapshot] = []


def _shared() -> Snapshot:
    """One copy for all examples, with a secret file right beside it."""
    if not _made:
        import tempfile

        folder = Path(tempfile.mkdtemp())
        _made.append(copy(folder, {"src/a.py": "a = 1\n"}))
        for place in (folder, _made[0].folder, _made[0].root):
            (place / "secret.txt").write_text("a = outside\n")
    return _made[0]


def test_a_file_that_became_a_link_is_not_followed(tmp_path: Path) -> None:
    made = copy(tmp_path, {"src/a.py": "a\n"})
    (made.root / "src/a.py").unlink()
    (made.root / "src/a.py").symlink_to("/etc/hosts")
    with pytest.raises(InspectionError):
        made.read("src/a.py")


def test_long_files_and_lists_come_in_parts(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {f"src/p{n % 3}/f{n}.py": "x = 1\n" for n in range(210)}
    files["src/long.py"] = "".join(f"line_{n} = {n}\n" for n in range(1, 1001))
    files["src/wide.py"] = "y" * 5000
    made = copy(tmp_path, files)
    assert reader.listing(made, "src") == (
        "src/long.py\nsrc/p0/ (70 files)\nsrc/p1/ (70 files)\nsrc/p2/ (70 files)\nsrc/wide.py"
    )
    assert len(reader.listing(made, "src/p1").split("\n")) == 70
    first = reader.read(made, "src/long.py").split("\n")
    assert (
        first[0] == "src/long.py, lines 1 to 250 of 1001" and first[-1] == "  250  line_250 = 250"
    )
    later = reader.read(made, "src/long.py", 990, 992).split("\n")
    assert later == ["src/long.py, lines 990 to 992 of 1001", "  990  line_990 = 990",
                     "  991  line_991 = 991", "  992  line_992 = 992"]  # fmt: skip
    assert len(reader.read(made, "src/wide.py")) < 500
    with pytest.raises(InspectionError, match="only 1001 lines"):
        reader.read(made, "src/long.py", 2000)
    found = reader.search(made, "X = 1", "src/p0").split("\n")
    assert len(found) == reader.MOST_FOUND + 1 and found[-1].startswith("and 20 more")
    assert reader.search(made, "nowhere", "") == "nothing was found"


def test_deleting_works_even_if_folders_are_locked(tmp_path: Path) -> None:
    made = copy(tmp_path, {"src/deep/a.py": "a\n"})
    for folder in (made.root / "src/deep", made.root / "src"):
        folder.chmod(0o500)
    assert snapshot.remove(made.folder) and not made.folder.exists()
    assert not snapshot.remove(made.folder)


# Nothing is run


def test_copying_runs_nothing_from_the_project(tmp_path: Path) -> None:
    project, ran = tmp_path / "project", tmp_path / "ran"
    touch = f"touch {ran}"
    digest = commit(project, {
        "src/a.py": "a = 1\n", ".gitattributes": "*.py filter=evil diff=evil\n",
        ".gitmodules": f'[submodule "x"]\n\tpath = x\n\turl = ext::sh -c {touch!r}\n',
    })  # fmt: skip
    for key in ("filter.evil.smudge", "filter.evil.process", "core.fsmonitor", "core.sshCommand",
                "uploadpack.packObjectsHook", "core.pager",
                "core.alternateRefsCommand"):  # fmt: skip
        subprocess.run(["git", "config", key, touch], cwd=project, check=True)
    for hook in ("post-checkout", "pre-receive", "reference-transaction", "post-index-change"):
        path = project / ".git/hooks" / hook
        path.write_text(f"#!/bin/sh\n{touch}\n")
        path.chmod(0o755)
    made = take(scope(project, digest, "."), tmp_path / "copy")
    assert "src/a.py" in made.files and not ran.exists()
