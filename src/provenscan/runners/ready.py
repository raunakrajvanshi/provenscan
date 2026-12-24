"""What a real run still needs. Checked before anything starts or costs tokens."""

import os
from pathlib import Path

from provenscan.checks.sqli.templates import SET_ID
from provenscan.gateway.tokens import WEAK_ID
from provenscan.library.catalogue import open_catalogue


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def library() -> Path:
    return _path("PROVENSCAN_LIBRARY", "library_data")


def search() -> Path:
    return _path("PROVENSCAN_LIBRARY_DB", "data/library.db")


def data() -> Path:
    """Plans, traces and findings."""
    return _path("PROVENSCAN_RUNS", "data")


def _signed_in() -> bool:
    """Only looks. The Anthropic package finds and reads the credentials itself."""
    names = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")
    profiles = Path.home() / ".config/anthropic"
    return any(map(os.environ.get, names)) or (profiles.is_dir() and any(profiles.iterdir()))


def missing() -> list[str]:
    found: list[str] = []
    catalogue = open_catalogue(library())
    if catalogue.gaps:
        found.append(f"{len(catalogue.gaps)} tests aren't approved by a security reviewer")
    names = {SET_ID: "the database test values", WEAK_ID: "the list of weak secrets"}
    for name, reason in catalogue.list_gaps.items():
        found.append(f"{names[name]} ({name}): {reason}")
    if not search().exists():
        found.append("the library's search isn't built (provenscan library build)")
    if not _signed_in():
        found.append("there is no access to the AI provider (ant auth login)")
    return found
