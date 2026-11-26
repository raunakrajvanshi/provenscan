"""Secret-key seals that show whether stored records were altered."""

import hashlib
import hmac
import json
import os
from pathlib import Path


class SealError(Exception):
    """The key can't be used."""


def load_key(path: Path) -> bytes:
    """Read the sealing key, or create it on first use so that only this user can read it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = path.read_bytes()
        if len(key) < 32:
            raise SealError(f"the key file {path} is damaged") from None
        return key
    with os.fdopen(handle, "wb") as file:
        key = os.urandom(32)
        file.write(key)
    return key


def seal(key: bytes, *parts: object) -> str:
    return hmac.new(key, json.dumps(parts).encode(), hashlib.sha256).hexdigest()
