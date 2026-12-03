"""Download the outside sources listed in sources.yaml: python library_data/fetch.py

Each one is pinned to a version and a SHA-256. A copy that doesn't match is refused, so a change
made elsewhere can't slip into the library. Use --accept after reviewing a new version.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).parent
REGISTER = HERE / "sources.yaml"
_IN_REPOSITORY = re.compile(r"(https://github\.com/[^/]+/[^/]+)/blob/([0-9a-f]{40})/(.+)")
CWE_NOTICE = (
    "Copyright © 2006-2026, The MITRE Corporation. CWE is a trademark of The MITRE Corporation."
    " Reproduced under the CWE Terms of Use: https://cwe.mitre.org/about/termsofuse.html"
)


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "docs-fetch"})
    error: OSError | None = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(request, timeout=8) as reply:
                return reply.read()
        except OSError as problem:
            error = problem
    raise SystemExit(f"can't download {url}: {error}")


def from_repository(repository: str, commit: str, paths: list[str]) -> dict[str, bytes]:
    """Get files at one exact commit in a single fetch, without the rest of the repository."""
    with tempfile.TemporaryDirectory() as folder:

        def git(*words: str) -> None:
            subprocess.run(["git", "-C", folder, *words], check=True, capture_output=True)

        git("init", "-q")
        git("remote", "add", "origin", repository)
        git("fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit)
        git("checkout", "-q", commit, "--", *paths)
        return {path: (Path(folder) / path).read_bytes() for path in paths}


def cwe_page(data: bytes) -> bytes:
    """Keep the parts of a CWE record that help someone recognise and fix the weakness."""
    [item] = json.loads(data)["Weaknesses"]
    parts = [f"# CWE-{item['ID']}: {item['Name']}", item["Description"]]
    if extended := item.get("ExtendedDescription"):
        parts.append(extended)
    fixes = [m["Description"] for m in item.get("PotentialMitigations", []) if "Description" in m]
    if fixes:
        parts += ["## Potential mitigations", *fixes]
    lines = [textwrap.fill(" ".join(p.split()), 100) for p in parts]
    return ("\n\n".join([*lines, f"_{CWE_NOTICE}_"]) + "\n").encode()


def fetch_all(sources: list[dict[str, Any]]) -> dict[str, bytes]:
    """Return each source's content by ID."""
    repositories: dict[tuple[str, str], dict[str, str]] = {}
    pages: list[dict[str, Any]] = []
    for source in sources:
        if found := _IN_REPOSITORY.fullmatch(source["url"]):
            repositories.setdefault((found[1], found[2]), {})[found[3]] = source["id"]
        else:
            pages.append(source)
    contents: dict[str, bytes] = {}
    for (repository, commit), wanted in repositories.items():
        files = from_repository(repository, commit, list(wanted))
        contents |= {wanted[path]: data for path, data in files.items()}
    with ThreadPoolExecutor(8) as pool:
        for source, data in zip(pages, pool.map(download, [p["url"] for p in pages]), strict=True):
            contents[source["id"]] = cwe_page(data) if source["id"].startswith("cwe-") else data
    return contents


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--accept", action="store_true", help="record new hashes")
    accept = parser.parse_args().accept
    text = REGISTER.read_text()
    problems: list[str] = []
    sources = yaml.safe_load(text)
    contents = fetch_all(sources)
    for source in sources:
        data = contents[source["id"]]
        found = hashlib.sha256(data).hexdigest()
        if found != source["sha256"] and not accept:
            problems.append(f"{source['id']} doesn't match its recorded hash")
            continue
        head, tail = text.split(f"id: {source['id']}\n", 1)
        tail = tail.replace(f"sha256: {source['sha256']}", f"sha256: {found}", 1)
        text = f"{head}id: {source['id']}\n{tail}"
        path = HERE / "guides" / source["file"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if accept:
        REGISTER.write_text(text)
    print("\n".join(problems) or "Every source matches")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
