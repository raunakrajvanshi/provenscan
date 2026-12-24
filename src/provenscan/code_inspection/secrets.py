"""Find secrets in the copy and replace them, before anything else reads it.

Two searches look at every file: Gitleaks with its own rules, and the patterns below for what it
leaves alone, such as short passwords. Then both look again. If either search fails, doesn't finish
or still finds something, the inspection stops.
"""

import json
import math
import os
import re
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from provenscan.code_inspection.snapshot import InspectionError, Snapshot

GITLEAKS_VERSION = "8.30.1"
SECONDS, ROUNDS = 300, 3
MARK = "SECRET-REMOVED"
LEAST_EVERYWHERE = 8
"""A value this long is replaced in every file. A shorter one could be an ordinary word."""


class Secret(BaseModel):
    """What the owner is told. The value isn't here, on purpose."""

    model_config = ConfigDict(frozen=True)

    kind: str
    file: str
    line: int


@dataclass(frozen=True)
class Hit:
    kind: str
    file: str
    line: int
    last_line: int
    value: str = field(repr=False)


Search = Callable[[Snapshot], list[Hit]]

_WORDS = (
    r"pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key"
    r"|private[_-]?key|encryption[_-]?key|signing[_-]?key|credentials?|pepper|salt"
)
_NAMED = rf"(?i:[\w.-]*(?:{_WORDS})[\w.-]*)"
_CONFIGURATION = (".yaml", ".yml", ".ini", ".toml", ".cfg", ".conf", ".properties", ".md", ".txt",
                  ".rst", ".sh", ".tf", ".hcl")  # fmt: skip
_OURS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(
        r"(-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----.*?(?:-----END [A-Z ]*-----|\Z))", re.DOTALL)),
    ("password in an address", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]*:([^\s@'\"]{3,})@")),
    ("login token", re.compile(r"\b(eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)")),
    ("login token", re.compile(r"(?i)\b(?:bearer|basic)\s+([\w.~+/=-]{12,})")),
    # name = "value", "name": "value", name="value" and name: str = "value"
    ("value of a secret", re.compile(
        rf"""\b{_NAMED}["']?\]?\s*(?::\s*[\w.\[\] |]+?\s*)?(?::=|=>|==|!=|=|:|,)\s*"""
        r"""(?:[brufBRUF]{0,2})(?P<q>["'`]{3}|["'`])(?P<v>(?:(?!(?P=q)).){3,}?)(?P=q)""",
        re.DOTALL)),
    ("password in a comment", re.compile(
        rf"""(?:\#|//|--|/\*|\*|<!--).*?\b(?i:{_WORDS})\b(?:\s+(?:is|was)|\s*[:=])\s*["']?"""
        r"""([^\s"']{4,})""")),
)  # fmt: skip
_IN_PROSE = re.compile(rf"""\b(?i:{_WORDS})\b(?:\s+(?:is|was)|\s*[:=])\s+["'`]?([^\s"'`]{{4,}})""")
_DOCUMENTS = (".md", ".txt", ".rst", ".adoc", ".html")
_UNQUOTED = re.compile(
    rf"""^[ \t]*(?:-[ \t]+|export[ \t]+)?["']?{_NAMED}["']?[ \t]*[:=][ \t]*([^\s"'#]\S{{2,}})""",
    re.MULTILINE,
)
_TEXT = re.compile(r"""(?<![\w+/=-])([A-Za-z0-9+/_-]{28,}={0,2})(?![\w+/=-])""")
_HEX = re.compile(r"(?<![\w-])([0-9a-fA-F]{32,})(?![\w-])")
_CHECKSUM = re.compile(r"(?i)sha\d|checksum|integrity|digest|hash|commit|revision|etag")
_NOT_A_VALUE = re.compile(
    r"\{[^{}]*\}|%s|%\(\w+\)s|\$\{?[\w.]+\}?|\$\{\{(?:.*\}\})?|:\w+|<[\w .-]+>|\*+|x+|\.+"
    r"|(?i:none|null|true|false|bearer|string|required|optional)",
    re.IGNORECASE,
)


_MARKED = re.compile(rf"\[{MARK}:[\w-]+\]")


def _mark(kind: str) -> str:
    return f"[{MARK}:{kind.replace(' ', '-')}]"  # one word, so that no pattern cuts it in two


def _is_gone(value: str) -> bool:
    """Is there nothing left here but our mark?"""
    return MARK in value and len(re.sub(r"\W", "", _MARKED.sub("", value))) < 3


def _surprise(text: str) -> float:
    """How random a text looks, in bits for each character."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _random(text: str) -> Iterator[tuple[int, str]]:
    """Long values that look random, whatever they are called."""
    for line in re.finditer(r"[^\n]+", text):
        if _CHECKSUM.search(line[0]):
            continue
        for found in _TEXT.finditer(line[0]):
            value = found[1]
            mixed = all(re.search(kind, value) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
            if mixed and _surprise(value) >= 4.2:
                yield line.start() + found.start(1), value
        for found in _HEX.finditer(line[0]):
            if _surprise(found[1].lower()) >= 3:
                yield line.start() + found.start(1), found[1]


def in_text(name: str, text: str) -> list[Hit]:
    """What our own patterns find in one file."""
    found: list[tuple[str, int, str]] = [("random value", *one) for one in _random(text)]
    patterns = list(_OURS)
    if Path(name).suffix.lower() in _CONFIGURATION or "." not in Path(name).name:
        patterns.append(("value of a secret", _UNQUOTED))
    if Path(name).suffix.lower() in _DOCUMENTS:
        patterns.append(("password in a document", _IN_PROSE))
    for kind, pattern in patterns:
        for match in pattern.finditer(text):
            group = "v" if "v" in pattern.groupindex else 1
            found.append((kind, match.start(group), match[group]))
    hits: list[Hit] = []
    for kind, start, value in found:
        if _is_gone(value) or _NOT_A_VALUE.fullmatch(value.strip()):
            continue
        line = text.count("\n", 0, start) + 1
        hits.append(Hit(kind, name, line, line + value.count("\n"), value))
    return hits


def clean(text: str) -> str:
    """A sentence about the code, without a value that somebody may have copied into it."""
    for hit in in_text("reason.py", text):
        text = text.replace(hit.value, _mark(hit.kind))
    return text


def our_search(snapshot: Snapshot) -> list[Hit]:
    return [hit for name in sorted(snapshot.files) for hit in in_text(name, snapshot.read(name))]


@dataclass(frozen=True)
class Gitleaks:
    program: Path

    def check(self) -> None:
        if not self.program.is_file():
            raise InspectionError(
                "the search for secrets isn't installed (provenscan code install-scanner)"
            )
        version = self._run("version").stdout.strip().removeprefix("v")
        if version != GITLEAKS_VERSION:
            raise InspectionError(f"Gitleaks must be version {GITLEAKS_VERSION}, not {version!r}")

    def _run(self, *words: str) -> subprocess.CompletedProcess[str]:
        """No environment, so no setting from outside can change what is found."""
        try:
            return subprocess.run(
                [str(self.program.resolve()), *words], capture_output=True, text=True,
                timeout=SECONDS, env={}, stdin=subprocess.DEVNULL, cwd="/",
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as error:
            raise InspectionError(
                f"the search for secrets didn't finish: {type(error).__name__}"
            ) from None

    def __call__(self, snapshot: Snapshot) -> list[Hit]:
        """The values stay in memory: the report comes through a pipe, not through a file."""
        self.check()
        control = snapshot.folder / "control"
        settings = snapshot.folder / "gitleaks.toml"
        control.mkdir(exist_ok=True)
        planted = f"ghp_{os.urandom(18).hex()}"
        (control / "planted.py").write_text(f'github = "{planted}"\n')
        settings.write_text("[extend]\nuseDefault = true\n")
        try:
            done = self._run(
                "dir", str(snapshot.folder), "--config", str(settings), "--gitleaks-ignore-path",
                "/nonexistent", "--ignore-gitleaks-allow", "--no-banner", "--no-color",
                "--exit-code", "0", "--report-format", "json", "--report-path", "-",
                "--log-level", "warn",
            )  # fmt: skip
        finally:
            (control / "planted.py").unlink(missing_ok=True)
            control.rmdir()
            settings.unlink(missing_ok=True)
        if done.returncode:
            raise InspectionError("the search for secrets failed")
        try:
            hits = [_read(one, snapshot) for one in json.loads(done.stdout)]
        except (ValueError, KeyError, TypeError):
            raise InspectionError("the search for secrets gave no readable answer") from None
        if not any(planted in hit.value for hit in hits):
            # We hid one ourselves. A search that misses it proves nothing about the others.
            raise InspectionError("the search for secrets missed a secret that was planted for it")
        return [hit for hit in hits if hit.file in snapshot.files]


def _read(one: dict[str, object], snapshot: Snapshot) -> Hit:
    path = Path(str(one["File"]))
    inside = path.is_relative_to(snapshot.root)
    name = path.relative_to(snapshot.root).as_posix() if inside else str(path)
    first, last = int(str(one["StartLine"])), int(str(one["EndLine"]))
    return Hit(str(one["RuleID"]).replace("-", " "), name, first, last, str(one["Secret"]))


def _without(text: str, hits: Iterable[Hit]) -> str:
    """Take values out and keep every line where it was, so that places in the code stay right."""
    for hit in sorted(hits, key=lambda hit: len(hit.value), reverse=True):
        lines = text.split("\n")
        first, last = hit.line - 1, max(hit.last_line, hit.line)
        part = "\n".join(lines[first:last])
        gone = _mark(hit.kind) + "\n" * hit.value.count("\n")
        if hit.value and hit.value in part:
            part = part.replace(hit.value, gone)
        elif hit.value not in text and MARK not in part:
            # It was written in another way, for example encoded. Then the whole line goes.
            part = "\n".join([_mark(hit.kind), *[""] * (last - first - 1)])
        text = "\n".join([*lines[:first], part, *lines[last:]])
    return text


def hide(snapshot: Snapshot, searches: Iterable[Search]) -> tuple[Secret, ...]:
    """Replace every secret that can be found. Raise unless a last search finds nothing."""
    searches = tuple(searches)
    found: dict[Secret, None] = {}
    for _ in range(ROUNDS):
        hits = [hit for search in searches for hit in search(snapshot)]
        if not hits:
            return tuple(sorted(found, key=lambda one: (one.file, one.line, one.kind)))
        places = {(one.file, one.line) for one in found}
        for hit in hits:
            if (hit.file, hit.line) not in places:  # one secret can match several patterns
                places.add((hit.file, hit.line))
                found[Secret(kind=hit.kind, file=hit.file, line=hit.line)] = None
        everywhere = {h.value: h.kind for h in hits if len(h.value) >= LEAST_EVERYWHERE}
        for name in snapshot.files:
            before = snapshot.read(name)
            text = _without(before, [hit for hit in hits if hit.file == name])
            for value in sorted(everywhere, key=len, reverse=True):
                text = text.replace(value, _mark(everywhere[value]) + "\n" * value.count("\n"))
            if text != before:
                snapshot.rewrite(name, text)
    raise InspectionError("some secrets couldn't be taken out of the code")
