"""A small library with a stand-in for the search model, which would be slow to load."""

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

from provenscan.checks.sqli.templates import read_templates
from provenscan.gateway.tokens import read_weak_secrets
from provenscan.library.catalogue import Catalogue, EntryApproval, read_entries, source_ids
from provenscan.library.embedding import Vectors
from provenscan.library.passages import Document, Kind, entry_document, split
from provenscan.library.search import KnowledgeLibrary, words
from provenscan.library.store import Store

DATA = Path(__file__).parent.parent / "library_data"
ENTRIES, _ = read_entries(DATA / "catalogue", source_ids(DATA))
TEMPLATES = read_templates(DATA / "sql_templates.yaml")
WEAK = read_weak_secrets()


class WordEmbedder:
    """Texts with the same words are alike. It knows nothing about meaning."""

    name = "words"

    def documents(self, texts: Sequence[str]) -> Vectors:
        found = np.full((len(texts), 256), 1e-3, np.float32)
        for row, text in zip(found, texts, strict=True):
            for word in words(text):
                row[hashlib.sha256(word.encode()).digest()[0]] += 1
        return found / np.linalg.norm(found, axis=1, keepdims=True)

    def question(self, text: str) -> Vectors:
        return self.documents([text])[0]


def catalogue(*ids: str, lists: bool = True) -> Catalogue:
    """Approve entries in memory only, for a test. The lists that they need come with them."""
    at = datetime(2031, 3, 3, tzinfo=UTC)
    return Catalogue(
        ENTRIES,
        [
            EntryApproval(id=e.id, version=e.version, digest=e.digest, by="A test", at=at)
            for e in (*ENTRIES, TEMPLATES, WEAK)
            if e.id in ids
            or (e is TEMPLATES and lists and any(i.startswith("SQLI") for i in ids))
            or (e is WEAK and lists and "JWT-04" in ids)
        ],
        templates=TEMPLATES,
        weak_secrets=WEAK,
    )


def document(name: str, text: str, project: str = "", kind: Kind | None = None) -> Document:
    return Document(
        id=name,
        kind=kind or ("project" if project else "guide"),
        title=name,
        version="1",
        project_id=project,
        sections=split(text, name),
    )


class World:
    def __init__(self, path: Path, approved: Sequence[str] = ()) -> None:
        self.path = path / "library.db"
        self.embedder = WordEmbedder()
        self.store = Store(self.path, self.embedder)
        self.approve(*approved)

    def approve(self, *ids: str, least: float = 0, lists: bool = True) -> None:
        """The real threshold was set for the real model, so it is off unless a test sets one."""
        entries = catalogue(*ids, lists=lists)
        self.library = KnowledgeLibrary(entries, self.store, self.embedder, least, least)

    def share_entries(self) -> None:
        self.store.replace_shared([entry_document(entry) for entry in ENTRIES])
