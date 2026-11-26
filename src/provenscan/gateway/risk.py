"""Spot requests that could change data or make the database wait.

This is a backstop. The check modules build SQL tests only from approved, harmless templates, and
no filter can recognise every way to write a database command.
"""

import json
import re
from collections.abc import Iterable, Mapping
from urllib.parse import unquote_plus

from provenscan.gateway.models import MAX_DELAY_SECONDS, Blocked

_READS = frozenset({"GET", "HEAD", "OPTIONS"})
_OVERRIDES = frozenset({"x-http-method-override", "x-http-method", "x-method-override"})
_WRITES = re.compile(
    r"\b(?:insert\s+into|replace\s+into|merge\s+into|delete\s+from|update\s+\S+\s+set|truncate\s+"
    r"|(?:drop|alter|create)\s+(?:\w+\s+)*?(?:table|database|schema|user|role|view|index|function"
    r"|procedure|trigger|extension|sequence|column)"
    r"|grant\s+.+\s+to|revoke\s+.+\s+from|copy\s+.+\s+(?:from|to)|into\s+(?:out|dump)file"
    r"|xp_cmdshell|load_file|load_extension|lo_(?:import|export|unlink|put|from_bytea)"
    r"|pg_(?:read|write|ls|terminate|cancel|reload)\w*|dblink\w*|setval|set_config|nextval"
    r"|exec(?:ute)?\s+\S|attach\s+database|vacuum|shutdown|_method=)",
)
_WAIT_WORDS = re.compile(
    r"pg_sleep\w*|\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\b|receive_message|\bdbms_\w+\.sleep"
    r"|\brandomblob\s*\(\s*\d{6}|\bgenerate_series\s*\([^,]*,\s*\d{6}|\bpg_advisory\w*"
)
_WAITS = re.compile(
    r"(?:pg_sleep|(?<![\w.])sleep)\s*\(\s*(\d{1,4}(?:\.\d{1,6})?)\s*\)"
    r"|\bwaitfor(?:\s|%20|\+)+delay(?:\s|%20|\+)+"
    r"(?:'|%27)0{1,2}:0{1,2}:(\d{1,2}(?:\.\d{1,6})?)(?:'|%27)"
)


def _readings(text: str) -> set[str]:
    """The text as different layers of a target might read it."""
    found = {text}
    for _ in range(3):
        text = unquote_plus(text)
        found.add(text)
    for item in list(found):
        found.add(re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), item))
        found.add(re.sub(r"\\[nrt]", " ", item))
    for item in list(found):
        # Comments can hide a command, and MySQL runs what is inside /*! */.
        found.add(re.sub(r"/\*.*?\*/|--[^\n]*\n|#[^\n]*\n", " ", item, flags=re.DOTALL))
        found.add(re.sub(r"/\*!?\d*|\*/", " ", item))
    return {re.sub(r"[\"`\[\]]", "", item).casefold() for item in found} | {
        item.casefold() for item in found
    }


def _parts(sent: str, headers: Mapping[str, str], body: str | None) -> Iterable[str]:
    return (sent, *headers.values(), body or "")


def requested_delay(sent: str, headers: Mapping[str, str], body: str | None) -> float:
    """How long this request asks the database to wait. Refuse if it's too long or unclear."""
    longest = 0.0
    readings = [reading for part in _parts(sent, headers, body) for reading in _readings(part)]
    for reading in readings:
        waits = [float(a or b) for a, b in _WAITS.findall(reading)]
        if len(_WAIT_WORDS.findall(reading)) > len(waits):
            raise Blocked("limits", "a database delay must be a plain number of seconds")
        longest = max(longest, sum(waits))
    if longest > MAX_DELAY_SECONDS:
        raise Blocked("limits", f"a database delay can be {MAX_DELAY_SECONDS} seconds at most")
    return longest


def changes_data(method: str, sent: str, headers: Mapping[str, str], body: str | None) -> str:
    """Say why this request needs a person's approval, or return an empty string."""
    if method not in _READS:
        return f"{method} requests can change data"
    if any(name.lower() in _OVERRIDES for name in headers):
        return "a header asks the target to use another method"
    if any(_WRITES.search(r) for part in _parts(sent, headers, body) for r in _readings(part)):
        return "it contains a command that can change a database"
    return ""


def endpoint(origin: str, path: str) -> str:
    """Group addresses that differ only by an ID or a test value: /notes/7 becomes /notes/*."""
    plain = re.compile(r"[A-Za-z][A-Za-z_.-]{0,39}")
    return origin + "/".join(p if not p or plain.fullmatch(p) else "*" for p in path.split("/"))


def size(sent: str, headers: Mapping[str, str], body: str | None) -> int:
    return len(sent) + len(json.dumps(dict(headers))) + len((body or "").encode(errors="replace"))
