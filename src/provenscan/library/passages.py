"""Documents to search, split at their headings so that each passage keeps its place."""

import hashlib
import json
import re
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple, cast

import yaml
from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator

from provenscan.library.catalogue import CatalogueEntry, LibraryError

Kind = Literal["catalogue", "guide", "project", "finding"]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
LONGEST = 1600  # characters. The embedding model reads about 2,000.
LARGEST_FILE = 2_000_000

_MARKDOWN = re.compile(r"(#{1,6})\s+(.*?)[\s#]*")
_NUMBERED = re.compile(r"(\d+(?:\.\d+)*)\.\s+(\S.*)")
_FENCE = re.compile(r"\s*(`{3,}|~{3,})")
_NOT_CONTENT = re.compile(r"^(_Copyright .*_|\|ID +\|\n\|-+\|\n\|WSTG-.*\|)$", re.MULTILINE)
_NOT_GUIDANCE = {"references", "tools", "related test cases", "iana considerations"}


class Section(NamedTuple):
    heading: str
    """The headings that lead here, such as "Threats on JWTs > Key type confusion"."""
    text: str


class Document(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: Name
    kind: Kind
    title: Name
    version: Name
    project_id: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ""
    sections: tuple[Section, ...]

    @model_validator(mode="after")
    def _belongs_somewhere(self) -> "Document":
        if (self.kind in ("project", "finding")) != bool(self.project_id):
            raise ValueError(
                "project documents and findings need a project, and others can't have one"
            )
        return self


def _lines(text: str, *, numbered: bool) -> Iterator[tuple[int, str]]:
    """Give each line with its heading level, or 0 for ordinary text."""
    fence = ""
    if numbered:  # a long heading continues on the next line, further in than ordinary text
        text = re.sub(r"^(\d+(?:\.\d+)*\.  .*)\n {6,}(\S.*)$", r"\1 \2", text, flags=re.MULTILINE)
    for line in text.splitlines():
        if not numbered and (mark := _FENCE.match(line)):
            if not fence:
                fence = mark[1]
            elif mark[1].startswith(fence) and line.strip() == mark[1]:
                fence = ""
            yield 0, line
        elif fence:
            yield 0, line
        elif numbered and (found := _NUMBERED.fullmatch(line)):
            yield found[1].count(".") + 1, f"{found[1]} {found[2]}"
        elif not numbered and (found := _MARKDOWN.fullmatch(line)) and found[2]:
            yield len(found[1]), found[2]
        else:
            yield 0, line


def _blocks(text: str) -> Iterator[str]:
    """Paragraphs, with each code sample kept whole if it fits."""
    block: list[str] = []
    fence = ""
    for line in text.splitlines():
        if mark := _FENCE.match(line):
            fence = "" if fence else mark[1]
        if line.strip() or fence:
            block.append(line)
        elif block:
            yield "\n".join(block)
            block = []
    if block:
        yield "\n".join(block)


def _cut(block: str) -> Iterator[str]:
    """Cut a block that is too long at the ends of lines, or anywhere in a very long line."""
    piece = ""
    for line in block.splitlines():
        for part in textwrap.wrap(line, LONGEST, drop_whitespace=False) or [""]:
            if piece and len(piece) + len(part) + 1 > LONGEST:
                yield piece
                piece = ""
            piece = f"{piece}\n{part}" if piece else part
    if piece:
        yield piece


def _pack(text: str) -> Iterator[str]:
    """Join short paragraphs into passages of at most LONGEST characters."""
    passage = ""
    for block in _blocks(text):
        for piece in _cut(block) if len(block) > LONGEST else [block]:
            if passage and len(passage) + len(piece) + 2 > LONGEST:
                yield passage
                passage = ""
            passage = f"{passage}\n\n{piece}" if passage else piece
    if passage.strip():
        yield passage


def split(
    text: str, title: str, *, numbered: bool = False, guide: bool = False
) -> tuple[Section, ...]:
    """Split at headings, and then by length. Guides lose their reference lists."""
    found: list[Section] = []
    path: list[tuple[int, str]] = []
    body: list[str] = []
    started = not numbered  # an RFC's front matter has no numbered heading

    def close() -> None:
        names = [name for _, name in path]
        if started and not (
            guide and any(name.lower().lstrip("0123456789. ") in _NOT_GUIDANCE for name in names)
        ):
            shown = names[1:] if guide and not numbered else names  # without the page's title
            heading = " > ".join(shown) or title
            found.extend(Section(heading, part) for part in _pack(textwrap.dedent("\n".join(body))))
        body.clear()

    for level, line in _lines(text, numbered=numbered):
        if level:
            close()
            started = True
            while path and path[-1][0] >= level:
                path.pop()
            path.append((level, line))
        else:
            body.append(line)
    close()
    return tuple(found)


def entry_document(entry: CatalogueEntry) -> Document:
    """The version holds the digest, so a passage can be matched to one approved text."""
    return Document(
        id=entry.id,
        kind="catalogue",
        title=entry.title,
        version=f"{entry.version} ({entry.digest[:12]})",
        sections=split(entry.as_text(), entry.title),
    )


def read_guides(data: Path) -> list[Document]:
    """Read every outside source. One that differs from its recorded hash is refused."""
    guides: list[Document] = []
    for source in yaml.safe_load((data / "sources.yaml").read_text()):
        content = (data / "guides" / source["file"]).read_bytes()
        if hashlib.sha256(content).hexdigest() != source["sha256"]:
            raise LibraryError(f"{source['id']} isn't the recorded version, run fetch.py")
        text = _NOT_CONTENT.sub("", content.decode("utf-8-sig"))
        title = f"{source['publisher']}: {source['title']}"
        numbered = source["file"].endswith(".txt")
        guides.append(
            Document(
                id=source["id"],
                kind="guide",
                title=title,
                version=source["version"],
                sections=split(text, title, numbered=numbered, guide=True),
            )
        )
    return guides


def _dump(data: object) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)


def _split_data(data: dict[str, Any]) -> tuple[Section, ...]:
    """One section for each top-level name, or for each operation of an OpenAPI document."""
    found: list[Section] = []
    for name, value in data.items():
        parts: dict[str, object] = {str(name): value}
        if name == "paths" and isinstance(value, dict):
            parts = {
                f"{str(method).upper()} {path}": operation
                for path, methods in cast(dict[str, Any], value).items()
                for method, operation in (
                    cast(dict[str, Any], methods) if isinstance(methods, dict) else {"": methods}
                ).items()
            }
        for heading, part in parts.items():
            found.extend(Section(heading, text) for text in _pack(f"{heading}\n{_dump(part)}"))
    return tuple(found)


def read_project_document(path: Path, project_id: str, name: str | None = None) -> Document:
    """Read Markdown, text, or a JSON or YAML file such as an OpenAPI document."""
    suffix = path.suffix.lower()
    if suffix not in (".md", ".txt", ".json", ".yaml", ".yml"):
        raise LibraryError(f"{path.name} must be a .md, .txt, .json or .yaml file")
    content = path.read_bytes()
    if len(content) > LARGEST_FILE:
        raise LibraryError(f"{path.name} is larger than 2 MB")
    try:
        text = content.decode("utf-8-sig")
        if suffix in (".md", ".txt"):
            sections = split(text, path.stem)
        else:
            data: object = json.loads(text) if suffix == ".json" else yaml.safe_load(text)
            named = cast(dict[str, Any], data if isinstance(data, dict) else {path.stem: data})
            sections = _split_data(named)
    except (UnicodeDecodeError, ValueError, yaml.YAMLError, RecursionError) as error:
        raise LibraryError(f"{path.name} can't be read") from error
    if not any(section.text.strip() for section in sections):
        raise LibraryError(f"{path.name} has no text")
    return Document(
        id=name or path.name,
        kind="project",
        title=path.name,
        version=hashlib.sha256(content).hexdigest()[:12],
        project_id=project_id,
        sections=sections,
    )
