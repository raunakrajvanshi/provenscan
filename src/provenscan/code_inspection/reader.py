"""List, search and read the copy. Nothing here writes, runs or opens anything else."""

from collections import Counter

from provenscan.code_inspection.snapshot import InspectionError, Snapshot

MOST_LISTED, MOST_FOUND = 200, 50
MOST_LINES, MOST_TEXT, LONGEST_LINE = 250, 12_000, 400


def _under(snapshot: Snapshot, folder: str) -> list[str]:
    """The names below a folder. Only names from the copy's own list can come back."""
    start = "" if folder in ("", ".") else folder.removesuffix("/") + "/"
    found = sorted(name for name in snapshot.files if name.startswith(start) or name == folder)
    if not found:
        raise InspectionError(f"{folder[:200]!r} isn't in the approved copy of the code")
    return found


def listing(snapshot: Snapshot, folder: str = "") -> str:
    names = _under(snapshot, folder)
    if len(names) <= MOST_LISTED:
        return "\n".join(names)
    depth = 0 if folder in ("", ".") else folder.removesuffix("/").count("/") + 1
    count = Counter("/".join(name.split("/")[: depth + 1]) for name in names)
    lines = [name if name in snapshot.files else f"{name}/ ({n} files)"
             for name, n in sorted(count.items())]  # fmt: skip
    more = [f"and {len(lines) - MOST_LISTED} more"] if len(lines) > MOST_LISTED else []
    return "\n".join([*lines[:MOST_LISTED], *more])


def search(snapshot: Snapshot, text: str, folder: str = "") -> str:
    """Plain text, not a pattern, because a pattern can be made to run for hours."""
    wanted, found, count = text.casefold(), list[str](), 0
    for name in _under(snapshot, folder):
        for number, line in enumerate(snapshot.read(name).split("\n"), 1):
            if wanted in line.casefold():
                count += 1
                if count <= MOST_FOUND:
                    found.append(f"{name}:{number}: {line.strip()[:LONGEST_LINE]}")
    if not count:
        return "nothing was found"
    more = [f"and {count - MOST_FOUND} more. Search in one folder"] if count > MOST_FOUND else []
    return "\n".join([*found, *more])


def read(snapshot: Snapshot, name: str, start: int = 1, end: int | None = None) -> str:
    lines = snapshot.read(name).split("\n")
    if start > len(lines):
        raise InspectionError(f"the file has only {len(lines)} lines")
    last = min(end or len(lines), len(lines), start + MOST_LINES - 1)
    shown: list[str] = []
    size = 0
    for number in range(start, last + 1):
        line = f"{number:>5}  {lines[number - 1][:LONGEST_LINE]}"
        size += len(line) + 1
        if shown and size > MOST_TEXT:
            last = number - 1
            break
        shown.append(line)
    return "\n".join([f"{name}, lines {start} to {last} of {len(lines)}", *shown])
