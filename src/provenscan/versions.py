"""Which version of ProvenScan this is, so that a result can be traced back to it."""

import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def code_version(root: Path = ROOT) -> str:
    """The commit, marked if files have changed since."""

    def git(*words: str) -> str:
        done = subprocess.run(["git", "-C", str(root), *words], capture_output=True, text=True)
        return done.stdout.strip() if done.returncode == 0 else ""

    commit = git("rev-parse", "HEAD")
    return (commit + (" with changes" if git("status", "--porcelain") else "")) or "unknown"


def library_version(data: Path = ROOT / "library_data") -> str:
    """Changes with any test, approval or outside source."""
    digest = hashlib.sha256()
    names = [*sorted(data.glob("catalogue/*.yaml")), data / "approvals.yaml", data / "sources.yaml"]
    for path in names:
        if path.exists():
            digest.update(f"{path.name}\0".encode() + path.read_bytes())
    return digest.hexdigest()[:12]
