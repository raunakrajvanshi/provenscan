"""Turn text into numbers that capture its meaning, on this computer."""

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol, cast

import numpy as np
from numpy.typing import NDArray

from provenscan.library.catalogue import LibraryError

MODEL = "BAAI/bge-small-en-v1.5"  # MIT licence, 133 MB
REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
WEIGHTS = "3c9f31665447c8911517620762200d2245a2518d6e7208acc78cd9db317e21ad"
# No pickled files, which could run code when they are loaded.
FILES = ["*.json", "vocab.txt", "model.safetensors"]
QUESTION = "Represent this sentence for searching relevant passages: "

type Vectors = NDArray[np.float32]
"""One row for each text, each of length 1, so that a product gives the likeness."""


class Embedder(Protocol):
    name: str

    def documents(self, texts: Sequence[str]) -> Vectors: ...
    def question(self, text: str) -> Vectors: ...


def _model_folder(*, download: bool) -> Path:
    import huggingface_hub

    try:
        folder = cast(Any, huggingface_hub).snapshot_download(
            MODEL, revision=REVISION, allow_patterns=FILES, local_files_only=not download
        )
    except OSError as error:
        if download:
            raise LibraryError(f"can't download the search model: {error}") from error
        raise LibraryError("run: provenscan library fetch-model") from error
    return Path(folder)


def fetch_model() -> str:
    """Download the model. Nothing else in the library uses the network."""
    _check(_model_folder(download=True))
    return f"{MODEL} at {REVISION[:12]}"


def _check(folder: Path) -> None:
    weights = folder / "model.safetensors"
    if not weights.exists():
        raise LibraryError("run: provenscan library fetch-model")
    with weights.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != WEIGHTS:
            raise LibraryError("the search model isn't the recorded version")


class LocalEmbedder:
    name = f"{MODEL}@{REVISION[:12]}"

    def __init__(self) -> None:
        folder = _model_folder(download=False)
        _check(folder)
        from sentence_transformers import SentenceTransformer

        self._model = cast(Any, SentenceTransformer)(
            str(folder), device="cpu", local_files_only=True
        )

    def _encode(self, texts: list[str]) -> Vectors:
        found = self._model.encode(
            texts, batch_size=8, normalize_embeddings=True, show_progress_bar=False
        )
        return np.asarray(found, dtype=np.float32)

    def documents(self, texts: Sequence[str]) -> Vectors:
        return self._encode(list(texts))

    def question(self, text: str) -> Vectors:
        return self._encode([QUESTION + text])[0]
