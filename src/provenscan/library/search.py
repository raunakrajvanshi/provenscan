"""Find guidance by its words and by its meaning. Tests themselves are looked up only by ID."""

import math
import re
from collections import Counter
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from provenscan.library.catalogue import Catalogue, CatalogueEntry, LibraryError, open_catalogue
from provenscan.library.embedding import Embedder, LocalEmbedder
from provenscan.library.passages import Kind, entry_document
from provenscan.library.store import Row, Store, as_matrix

Way = Literal["keyword", "meaning"]
ALL_KINDS: tuple[Kind, ...] = ("catalogue", "guide", "project", "finding")
MOST = 5
LONGEST_QUERY = 1000
_WORD = re.compile(r"[^\W_]+")
_COMMON = frozenset(
    _WORD.findall(
        "a an and are as at be by can do does for from how i if in is it its my of on or our should"
        " that the their then there they this to was we what when where which who will with you"
    )
)


class Passage(BaseModel):
    model_config = ConfigDict(frozen=True)

    document: str
    kind: Kind
    title: str
    version: str
    section: str
    text: str
    project_id: str
    likeness: float
    """How close the meaning is to the question, up to 1."""


def words(text: str) -> list[str]:
    """Lower-case words without the commonest ones. A plural counts as its singular."""
    found = (word for word in _WORD.findall(text.lower()) if word not in _COMMON)
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w for w in found]


def keyword_scores(query: str, texts: Sequence[str]) -> list[float]:
    """BM25. It counts only the given texts, so hidden ones can't affect the order."""
    counts = [Counter(words(text)) for text in texts]
    lengths = [count.total() for count in counts]
    usual = sum(lengths) / len(lengths) or 1
    scores = [0.0] * len(texts)
    for word in set(words(query)):
        holders = sum(word in count for count in counts)
        rarity = math.log(1 + (len(texts) - holders + 0.5) / (holders + 0.5))
        for n, count in enumerate(counts):
            if times := count[word]:
                scores[n] += (
                    rarity * times * 2.2 / (times + 1.2 * (0.25 + 0.75 * lengths[n] / usual))
                )
    return scores


def _ranks(scores: Sequence[float]) -> dict[int, int]:
    """Places from 1, for scores above zero."""
    order = sorted((n for n, score in enumerate(scores) if score > 0), key=lambda n: -scores[n])
    return {n: place for place, n in enumerate(order, 1)}


def fuse(rankings: Sequence[dict[int, int]]) -> list[int]:
    """Reciprocal rank fusion: a high place in either list counts, and in both counts more."""
    total: dict[int, float] = {}
    for ranking in rankings:
        for n, place in ranking.items():
            total[n] = total.get(n, 0) + 1 / (60 + place)
    return sorted(total, key=lambda n: (-total[n], n))


def _passage(row: Row, likeness: float) -> Passage:
    fields = row._asdict()
    del fields["vector"]
    return Passage(**fields, likeness=round(likeness, 4))


class KnowledgeLibrary:
    def __init__(self, catalogue: Catalogue, store: Store, embedder: Embedder) -> None:
        self._catalogue, self._store, self._embedder = catalogue, store, embedder

    def get(self, entry_id: str) -> CatalogueEntry:
        return self._catalogue.get(entry_id)

    def _readable(self, project_id: str, kinds: Collection[Kind]) -> list[Row]:
        """An entry can be found only while its exact version is approved."""
        approved = {(d.id, d.version) for d in map(entry_document, self._catalogue.entries)}
        rows = self._store.visible(project_id, list(kinds))
        return [r for r in rows if r.kind != "catalogue" or (r.document, r.version) in approved]

    def search(
        self,
        query: str,
        *,
        project_id: str,
        kinds: Collection[Kind] = ALL_KINDS,
        ways: Collection[Way] = ("keyword", "meaning"),
    ) -> list[Passage]:
        """Return up to 5 passages."""
        if not project_id.strip():
            raise LibraryError("a search needs a project")
        query = query[:LONGEST_QUERY].strip()
        rows = self._readable(project_id.strip(), kinds) if words(query) and kinds else []
        if not rows:
            return []
        likeness = [float(n) for n in as_matrix(rows) @ self._embedder.question(query)]
        rankings: list[dict[int, int]] = []
        if "keyword" in ways:
            texts = [f"{row.document} {row.title} {row.section} {row.text}" for row in rows]
            rankings.append(_ranks(keyword_scores(query, texts)))
        if "meaning" in ways:
            rankings.append(_ranks(likeness))
        return [_passage(rows[n], likeness[n]) for n in fuse(rankings)[:MOST]]


def open_store(db: Path) -> Store:
    return Store(db, LocalEmbedder())


def open_library(data: Path, db: Path) -> KnowledgeLibrary:
    embedder = LocalEmbedder()
    return KnowledgeLibrary(open_catalogue(data), Store(db, embedder), embedder)
