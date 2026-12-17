"""A record of what the tester did, step by step, without secrets."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from provenscan.gateway.redaction import GONE, SECRET_NAME, Redactor

LONGEST = 1000
_KEYS = re.compile(r"\b(?:sk|pk|ghp|gho|xox[abp]|AKIA)[-_A-Za-z0-9]{12,}")


class Trace:
    """One line of JSON for each step. With no folder, nothing is written at all."""

    def __init__(self, folder: Path | None, run_id: str, secrets: tuple[str, ...] = ()) -> None:
        self._path = folder / f"{run_id}.jsonl" if folder else None
        self._run_id = run_id
        self._redact = Redactor(secrets)
        if folder:
            folder.mkdir(parents=True, exist_ok=True)

    def clean(self, value: Any) -> Any:  # noqa: ANN401
        """Take secrets and personal data out of every text, however deep it is."""
        match value:
            case str():
                return _KEYS.sub(GONE, self._redact.everything(value, LONGEST))
            case dict():
                items = cast(dict[object, object], value).items()
                return {
                    self.clean(str(name)): GONE
                    if isinstance(item, str) and SECRET_NAME.search(str(name))
                    else self.clean(item)
                    for name, item in items
                }
            case list() | tuple():
                return [self.clean(item) for item in cast(list[object], value)]
            case None | bool() | int() | float():
                return value
            case _:
                return self.clean(str(value))

    def add(self, event: str, entry_id: str = "", **details: Any) -> None:  # noqa: ANN401
        if not self._path:
            return
        line = {"time": datetime.now(UTC).isoformat(), "run": self._run_id, "event": event}
        if entry_id:
            line["test"] = entry_id
        cleaned = {name: self.clean(value) for name, value in details.items()}
        with self._path.open("a") as file:
            file.write(json.dumps(line | cleaned) + "\n")


def read_trace(folder: Path, run_id: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (folder / f"{run_id}.jsonl").read_text().splitlines()]
