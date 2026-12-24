"""Where passages are kept. A project's text is read only for that project."""

import sqlite3
from collections.abc import Generator, Iterable, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from typing import NamedTuple

import numpy as np

from provenscan.library.catalogue import LibraryError
from provenscan.library.embedding import Embedder, Vectors
from provenscan.library.passages import Document, Kind

_TABLES = """
CREATE TABLE IF NOT EXISTS model (name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS documents (
    key INTEGER PRIMARY KEY,
    project TEXT NOT NULL,  -- empty for shared text
    id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK ((kind IN ('project', 'finding')) = (project <> '')),
    title TEXT NOT NULL,
    version TEXT NOT NULL,
    UNIQUE (project, id)
);
CREATE TABLE IF NOT EXISTS passages (
    key INTEGER PRIMARY KEY,
    document INTEGER NOT NULL REFERENCES documents (key) ON DELETE CASCADE,
    section TEXT NOT NULL,
    text TEXT NOT NULL,
    vector BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS passages_of ON passages (document);
"""


class Row(NamedTuple):
    document: str
    kind: Kind
    title: str
    version: str
    project_id: str
    section: str
    text: str
    vector: bytes


class Store:
    def __init__(self, path: Path, embedder: Embedder) -> None:
        self._path, self._embedder = path, embedder
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._open() as db:
            db.executescript(_TABLES)
            db.execute(
                "INSERT INTO model SELECT ? WHERE NOT EXISTS (SELECT 1 FROM model)",
                (embedder.name,),
            )
            [name] = db.execute("SELECT name FROM model").fetchone()
        if name != embedder.name:
            raise LibraryError(f"{path} was built with another search model, so build a new one")

    @contextmanager
    def _open(self) -> Generator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._path, timeout=5)) as db:
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA secure_delete = ON")  # overwrite removed text with zeros
            db.execute("PRAGMA temp_store = MEMORY")
            with db:
                yield db

    def _vectors(self, documents: Sequence[Document], known: Sequence[Row] = ()) -> Vectors:
        """Text that hasn't changed keeps its vector, because working one out is slow."""
        ready = {_context(r.title, r.section, r.text): r.vector for r in known}
        texts = [_context(d.title, s.heading, s.text) for d in documents for s in d.sections]
        new = [text for text in dict.fromkeys(texts) if text not in ready]
        if new:
            vectors = self._embedder.documents(new)
            ready |= {text: row.tobytes() for text, row in zip(new, vectors, strict=True)}
        return _matrix([ready[text] for text in texts])

    @staticmethod
    def _add(db: sqlite3.Connection, documents: Iterable[Document], vectors: Vectors) -> None:
        rows = iter(vectors)
        for document in documents:
            db.execute(
                "DELETE FROM documents WHERE project = ? AND id = ?",
                (document.project_id, document.id),
            )
            key = db.execute(
                "INSERT INTO documents (project, id, kind, title, version) VALUES (?, ?, ?, ?, ?)",
                (document.project_id, document.id, document.kind, document.title, document.version),
            ).lastrowid
            db.executemany(
                "INSERT INTO passages (document, section, text, vector) VALUES (?, ?, ?, ?)",
                [(key, s.heading, s.text, next(rows).tobytes()) for s in document.sections],
            )

    def add(self, documents: Sequence[Document]) -> None:
        """Add documents, or replace earlier versions of the same ones."""
        vectors = self._vectors(documents)
        with self._open() as db:
            self._add(db, documents, vectors)

    def replace_shared(self, documents: Sequence[Document]) -> None:
        """Make these the only shared documents, all at once."""
        if any(document.project_id for document in documents):
            raise LibraryError("a project's documents can't be shared")
        vectors = self._vectors(documents, self.visible("", ("catalogue", "guide")))
        with self._open() as db:
            db.execute("DELETE FROM documents WHERE project = ''")
            self._add(db, documents, vectors)

    def forget(self, project_id: str) -> int:
        """Remove a project's text and vectors from the file. Results are never kept anywhere."""
        if not project_id.strip():
            raise LibraryError("deleting needs a project")
        with self._open() as db:
            removed = db.execute("DELETE FROM documents WHERE project = ?", (project_id.strip(),))
            db.commit()
            db.execute("VACUUM")  # rebuild the file, so that no free page holds anything old
        return removed.rowcount

    def visible(self, project_id: str, kinds: Sequence[Kind]) -> list[Row]:
        """Read shared text and this project's text. Other projects' text never leaves here."""
        marks = ", ".join("?" * len(kinds))
        with self._open() as db:
            rows = db.execute(
                "SELECT d.id, d.kind, d.title, d.version, d.project, p.section, p.text, p.vector"
                " FROM passages p JOIN documents d ON d.key = p.document"
                f" WHERE d.project IN ('', ?) AND d.kind IN ({marks}) ORDER BY p.key",
                (project_id, *kinds),
            ).fetchall()
        return [Row(*row) for row in rows]


def project_texts(path: Path, project_id: str) -> list[str]:
    """Only the text of a project's own documents. This needs no search model."""
    if not path.exists() or not project_id.strip():
        return []
    with closing(sqlite3.connect(path, timeout=5)) as db:
        rows = db.execute(
            "SELECT p.text FROM passages p JOIN documents d ON d.key = p.document"
            " WHERE d.project = ? ORDER BY p.key", (project_id.strip(),),
        ).fetchall()  # fmt: skip
    return [text for (text,) in rows]


def _context(title: str, section: str, text: str) -> str:
    """The title and section tell the search model what a short passage is about."""
    return f"{title}: {section}\n{text}"


def _matrix(vectors: Sequence[bytes]) -> Vectors:
    return np.frombuffer(b"".join(vectors), np.float32).reshape(len(vectors), -1)


def as_matrix(rows: Sequence[Row]) -> Vectors:
    return _matrix([row.vector for row in rows])
